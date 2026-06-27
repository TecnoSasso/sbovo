use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::cmp::min;
use std::mem::swap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread;

mod server;

use pcap::Capture;
use pnet::packet::ethernet::{EthernetPacket, EtherTypes};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::Packet;

type SessionKey = (Ipv4Addr, u16, Ipv4Addr, u16);
const IDLE_EVICT_US: i64 = 5 * 60 * 1_000_000;  // 5 min
const SWEEP_EVERY_US: i64 = 10 * 1_000_000;  // 10 sec
const VULNBOX: Ipv4Addr = Ipv4Addr::new(10, 60, 7, 1);

/*

Proxy   : SYN
Vulnbox : SYN ACK
Proxy   : ACK

Vulnbox : PSH  <--
Proxy   : ACK
Proxy   : PSH  <--

*/

#[derive(Clone, Copy, Default)]
struct FentPakcet {
    pcap_ts: i64,
    tcp_flags: u8,
    from_vulnbox: bool,
    has_data: bool,
    has_flag: bool,
}


#[derive(Default)]
struct Window {
    buf: [FentPakcet; 4],
    len: usize,
}


impl Window {
    fn push(&mut self, pack: FentPakcet) {
        if self.len < 4 {
            self.buf[self.len] = pack;
            self.len += 1;
        } else {
            self.buf.copy_within(1..4, 0);  // Shift, discard oldest
            self.buf[3] = pack;
        }
    }
    fn last(&self) -> FentPakcet {
        self.buf[self.len - 1]
    }
}

struct FentSession {
    window: Window,
    min_turn: i64,       // Min raw RTT vulnbox -> client (not proxy -> client)
    handshake_time: i64,
    established: bool,
    last_vulnbox_psh_ts: Option<i64>,
    outbound: bool,
    flag_in: bool,
    flag_out: bool,
}

impl Default for FentSession {
    fn default() -> Self {
        FentSession {
            window: Window::default(),
            min_turn: i64::MAX,
            handshake_time: -1,
            established: false,
            last_vulnbox_psh_ts: None,
            outbound: false,
            flag_in: false,
            flag_out: false,
        }
    }
}

impl FentSession {
    fn len(&self) -> usize {
        self.window.len
    }
}


trait TcpFlagExt {
    fn is_fin(self) -> bool;
    fn is_syn(self) -> bool;
    fn is_rst(self) -> bool;
    fn is_ack(self) -> bool;
}

impl TcpFlagExt for u8 {
    fn is_fin(self) -> bool { self & 1 == 1 }
    fn is_syn(self) -> bool { self & 2 == 2 }
    fn is_rst(self) -> bool { self & 4 == 4 }
    fn is_ack(self) -> bool { self & 16 == 16 }
}


pub fn is_flag(payload: &[u8]) -> bool {
    let n = payload.len();
    if n < 32 { return false; }

    let mut i = 0;
    while i + 32 <= n {
        if payload[i + 31] != b'=' {
            i += 1;
            continue;
        }
        let mut bad = 0usize;
        for j in (0..31).rev() {
            let b = payload[i + j];
            if !b.is_ascii_uppercase() && !b.is_ascii_digit() {
                bad = j + 1;
                break;
            }
        }
        if bad == 0 {
            return true;
        }
        i += bad;
    }
    false
}


fn dispatch_packet(
    tcp_traffic: &mut HashMap<SessionKey, FentSession>, cap_pack: pcap::Packet, linktype: i32) -> Option<SessionKey> {
    
    // Sbrugna ethernet
    let ip_data: &[u8] = match linktype {
        1 => {
            let eth = EthernetPacket::new(cap_pack.data)?;
            if eth.get_ethertype() != EtherTypes::Ipv4 {
                return None;
            }
            &cap_pack.data[EthernetPacket::minimum_packet_size()..]
        }
        12 | 101 => cap_pack.data,
        _ => return None,
    };


    let ip_pack = Ipv4Packet::new(ip_data)?;
    if ip_pack.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return None;
    }

    let tcp_pack = TcpPacket::new(ip_pack.payload())?;

    let mut s_addr = ip_pack.get_source();
    let mut s_port = tcp_pack.get_source();
    let mut d_addr = ip_pack.get_destination();
    let mut d_port = tcp_pack.get_destination();

    if s_port > d_port {
        swap(&mut s_port, &mut d_port);
        swap(&mut s_addr, &mut d_addr);
    }
    let sess_key = (s_addr, s_port, d_addr, d_port);

    let flags = tcp_pack.get_flags();
    let payload = tcp_pack.payload();
    let fent_pack = FentPakcet {
        pcap_ts: cap_pack.header.ts.tv_sec * 1_000_000 + cap_pack.header.ts.tv_usec,
        tcp_flags: flags,
        from_vulnbox: ip_pack.get_source() == VULNBOX,
        has_data: !payload.is_empty(),
        has_flag: is_flag(payload),
    };

    let curr_sess = match tcp_traffic.entry(sess_key) {
        Entry::Occupied(e) => {
            let sess = e.into_mut();
            sess.window.push(fent_pack);
            sess
        }
        Entry::Vacant(e) => {
            let sess = e.insert(FentSession::default());
            sess.window.push(fent_pack);

            if fent_pack.tcp_flags.is_syn() && !fent_pack.tcp_flags.is_ack(){
                sess.outbound = fent_pack.from_vulnbox;
            }

            sess
        }
    };

    // More work/suffer getting handshake RTT
    if !curr_sess.established && curr_sess.len() >= 3 {
        let n = curr_sess.len();
        let p1 = curr_sess.window.buf[n-3];
        let p2 = curr_sess.window.buf[n-2];
        let p3 = curr_sess.window.buf[n-1];

        if p1.tcp_flags.is_syn() && !p1.tcp_flags.is_ack()        // client SYN
            && p2.tcp_flags & 18 == 18                            // vulnbox SYN-ACK
            && p3.tcp_flags.is_ack() && !p3.tcp_flags.is_syn()    // client ACK
            && p1.from_vulnbox != p2.from_vulnbox
            && p2.from_vulnbox != p3.from_vulnbox
        {
            curr_sess.established = true;
            curr_sess.handshake_time = p3.pcap_ts - p2.pcap_ts;
        }
    }

    Some(sess_key)
}

fn is_session_ended(sess: &FentSession) -> u8 {  // 0 Not ended, 1 Ended gracefully, 2 Ended BRUH
    let wind = &sess.window.buf;
    if wind[sess.len()-1].tcp_flags.is_rst() {
        return 1;
    }

    if sess.len() < 4 {
        return 0;
    }

    let p1 = wind[sess.len()-4];
    let p2 = wind[sess.len()-3];
    let p3 = wind[sess.len()-2];
    let p4 = wind[sess.len()-1];

    // FIN ACK-FIN ACK
    if p1.from_vulnbox != p2.from_vulnbox
        && p2.from_vulnbox == p3.from_vulnbox
        && p3.from_vulnbox != p4.from_vulnbox
        && p1.tcp_flags.is_fin() && p2.tcp_flags.is_ack()
        && p3.tcp_flags.is_fin() && p4.tcp_flags.is_ack()
    {
        return 1;
    }

    // Session reuse for some sht
    if p4.tcp_flags.is_syn() && !p4.tcp_flags.is_ack() {
        return 2;
    }

    return 0;
}

fn update_rtt(sess: &mut FentSession) {
    let pack = sess.window.last();
    if !pack.has_data {
        return;
    }
    
    if pack.from_vulnbox {
        sess.last_vulnbox_psh_ts = Some(pack.pcap_ts);
    }
    
    else if let Some(t_srv) = sess.last_vulnbox_psh_ts.take() {
        let turn = pack.pcap_ts - t_srv;
        sess.min_turn = min(sess.min_turn, turn);
    }
}


#[derive(Default)]
pub struct Shared {
    pub service_rtt: HashMap<u16, Vec<(i64, u8, i64)>>,
    pub hs_times: Vec<i64>,                    // Handshake rtt
    pub flag_in: HashMap<u16, u64>,            // Port -> flag in sessions
    pub flag_out: HashMap<u16, u64>,           // Port -> flag out sessions
    pub t_start: i64,                          // ts first seen packet
    pub t_end: i64,                            // ts of last seen packet
}


fn record(shared: &Mutex<Shared>, service: u16, sess: &FentSession) {
    let has_turn = sess.min_turn != i64::MAX;
    let has_hs = sess.handshake_time >= 0;
    if !has_turn && !has_hs && !sess.flag_in && !sess.flag_out {
        return;
    }

    let mut g = shared.lock().unwrap();
    if has_hs {
        g.hs_times.push(sess.handshake_time);
    }

    if has_turn {
        let mask = (sess.flag_in as u8) | ((sess.flag_out as u8) << 1);
        let ts = sess.window.last().pcap_ts;
        g.service_rtt.entry(service).or_default().push((sess.min_turn, mask, ts));
    }

    if sess.flag_in {
        *g.flag_in.entry(service).or_default() += 1;
    }
    if sess.flag_out {
        *g.flag_out.entry(service).or_default() += 1;
    }
}


fn process(shared: Arc<Mutex<Shared>>) {
    let mut cap = Capture::from_device("STOCAZZO").unwrap().open().unwrap();
    let linktype = cap.get_datalink().0;
    let mut tcp_traffic: HashMap<SessionKey, FentSession> = HashMap::new();

    let mut i: u64 = 0;
    let mut last_sweep: i64 = 0;
    let mut first_pkt = true;
    let mut t_last: i64 = 0;

    while let Ok(cap_pack) = cap.next_packet() {
        i += 1;
        if i % 200_000 == 0 {
            println!("{} M packets", i as f64 / 1_000_000.0);
        }

        let sess_key = match dispatch_packet(&mut tcp_traffic, cap_pack, linktype) {
            Some(k) => k,
            None => continue,
        };

        let curr_sess = tcp_traffic.get_mut(&sess_key).unwrap();
        let last_pack = curr_sess.window.last();

        let now = last_pack.pcap_ts;
        let service = sess_key.1;
        t_last = now;
        if first_pkt {
            first_pkt = false;
            shared.lock().unwrap().t_start = now;
        }

        // Fixing session end with the dispatched packet
        let status = is_session_ended(curr_sess);
        match status {
            0 => {
                let curr_sess = tcp_traffic.get_mut(&sess_key).unwrap();
                if last_pack.has_flag {
                    if last_pack.from_vulnbox { curr_sess.flag_out = true; }
                    else { curr_sess.flag_in = true; }
                }
                update_rtt(curr_sess);
            }
            1 => {
                let curr_sess = tcp_traffic.get_mut(&sess_key).unwrap();

                if last_pack.has_flag {
                    if last_pack.from_vulnbox { curr_sess.flag_out = true; }
                    else { curr_sess.flag_in = true; }
                }

                let sess = tcp_traffic.remove(&sess_key).unwrap();
                if !sess.outbound {
                    record(&shared, service, &sess);
                }
            }
            2 => {
                let sess = tcp_traffic.remove(&sess_key).unwrap();
                let curr_sess = tcp_traffic.entry(sess_key).or_default();
                curr_sess.window.push(last_pack);
                
                if last_pack.has_flag {
                    if last_pack.from_vulnbox { curr_sess.flag_out = true; }
                    else { curr_sess.flag_in = true; }
                }

                if !sess.outbound {
                    record(&shared, service, &sess);
                }

                if last_pack.tcp_flags.is_syn(){
                    curr_sess.outbound = last_pack.from_vulnbox;
                }
            }
            _ => (),
        }


        // Sweeps away inactive sessions
        if now - last_sweep >= SWEEP_EVERY_US {
            last_sweep = now;
            shared.lock().unwrap().t_end = now;  // Update webview slider
            let cutoff = now - IDLE_EVICT_US;
            tcp_traffic.retain(|key, sess| {
                let alive = sess.window.last().pcap_ts >= cutoff;
                if !alive && !sess.outbound {
                    record(&shared, key.1, sess);
                }
                alive
            });
        }
    }

    for (key, sess) in tcp_traffic.iter() {
        if !sess.outbound{ record(&shared, key.1, sess); }
    }

    shared.lock().unwrap().t_end = t_last;  // Same as last comment

    println!("Stream of {} packets ended", i);
}


fn main() {
    let shared = Arc::new(Mutex::new(Shared::default()));
    let reader = shared.clone();
    thread::spawn(move || process(reader));
    server::serve(shared, "127.0.0.1:8080");
}

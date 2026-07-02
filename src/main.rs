use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::cmp::min;
use std::mem::swap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::UNIX_EPOCH;

mod server;

use nfq_updated::{Queue, Verdict};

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
    ts: i64,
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
    flag_out_blocked: bool,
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
            flag_out_blocked: false,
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
    tcp_traffic: &mut HashMap<SessionKey, FentSession>, ip_pack: &Ipv4Packet, ts: i64) -> Option<SessionKey> {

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
        ts: ts,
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
            curr_sess.handshake_time = p3.ts - p2.ts;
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
        sess.last_vulnbox_psh_ts = Some(pack.ts);
    }
    
    else if let Some(t_srv) = sess.last_vulnbox_psh_ts.take() {
        let turn = pack.ts - t_srv;
        sess.min_turn = min(sess.min_turn, turn);
    }
}


#[derive(Default)]
pub struct Shared {
    pub service_rtt: HashMap<u16, Vec<(i64, u8, i64)>>,
    pub median_hs: i64,
    pub flag_in: HashMap<u16, u64>,            // Port -> flag in sessions
    pub flag_out: HashMap<u16, u64>,           // Port -> flag out sessions
    pub t_start: i64,                          // ts first seen packet
    pub t_end: i64,                            // ts of last seen packet
    pub threshold: i64,
}


fn record(shared: &Mutex<Shared>, service: u16, sess: &FentSession, hs_times: &mut Vec<i64>) {
    let has_turn = sess.min_turn != i64::MAX;
    let has_hs = sess.handshake_time >= 0;
    if !has_turn && !has_hs && !sess.flag_in && !sess.flag_out {
        return;
    }

    let mut sbox = shared.lock().unwrap();
    if has_hs {
        hs_times.push(sess.handshake_time);
    }

    sbox.median_hs = if hs_times.is_empty() {
        0
    } else {
        hs_times.sort_unstable();
        hs_times[hs_times.len() / 2]
    };

    if has_turn {
        let mask = (sess.flag_in as u8) | ((sess.flag_out as u8) << 1) | ((sess.flag_out_blocked as u8) << 2);
        let ts = sess.window.last().ts;
        sbox.service_rtt.entry(service).or_default().push((sess.min_turn, mask, ts));
    }

    if sess.flag_in {
        *sbox.flag_in.entry(service).or_default() += 1;
    }
    if sess.flag_out {
        *sbox.flag_out.entry(service).or_default() += 1;
    }
}


fn process(shared: Arc<Mutex<Shared>>){
    let mut queue = Queue::open().unwrap();
    queue.bind(0).expect("Failed to bind to queue 0");

    let mut tcp_traffic: HashMap<SessionKey, FentSession> = HashMap::new();

    let mut i: u64 = 0;
    let mut last_sweep: i64 = 0;
    let mut first_pkt = true;
    let mut t_last: i64 = 0;
    let mut hs_times: Vec<i64> = vec![];

    while let Ok(mut msg) = queue.recv() {

        let payload = msg.get_payload();

        // timestamp NFQUEUE kernel time (rip precision :/)
        let nfqa_ts = msg.get_timestamp().unwrap_or({
            println!("No kernel threshold");
            std::time::SystemTime::now()
        });


        let ip_pack = Ipv4Packet::new(&payload).expect("Failed to extract ip packet");
        let ts = nfqa_ts.duration_since(UNIX_EPOCH).unwrap().as_micros() as i64;

        // Actually taking care of the packet
        i += 1;
        if i % 1 == 0 {
            println!("{} M packets", i as f64 / 1_000_000.0);
            println!("{} threshold for now", shared.lock().unwrap().threshold);
        }

        let sess_key = match dispatch_packet(&mut tcp_traffic, &ip_pack, ts) {
            Some(k) => k,
            None => {
                msg.set_verdict(Verdict::Accept);
                queue.verdict(msg).unwrap();
                continue;
            }
        };
        
        msg.set_verdict(Verdict::Accept);  // Feeling optimistic

        let curr_sess = tcp_traffic.get_mut(&sess_key).unwrap();
        let last_pack = curr_sess.window.last();

        let now = last_pack.ts;
        let service = sess_key.1;
        t_last = now;

        if first_pkt {
            first_pkt = false;
            shared.lock().unwrap().t_start = now;
        }

        // Fixing session end with the dispatched packet
        let status = is_session_ended(curr_sess);
        match status {
            0 => {  // Not ended
                let curr_sess = tcp_traffic.get_mut(&sess_key).unwrap();
                if last_pack.has_flag {
                    if last_pack.from_vulnbox {
                        if (curr_sess.min_turn - shared.lock().unwrap().median_hs) > shared.lock().unwrap().threshold {
                            curr_sess.flag_out_blocked = true;
                            msg.set_verdict(Verdict::Drop);
                        }
                        else { curr_sess.flag_out = true; }
                    }
                    else { curr_sess.flag_in = true; }
                }
                update_rtt(curr_sess);
            }
            1 => {  // Ended gracefully
                let closed_sess = tcp_traffic.remove(&sess_key).unwrap();
                if !closed_sess.outbound { record(&shared, service, &closed_sess, &mut hs_times); }
            }
            2 => {  // Ended BRUH
                let closed_sess = tcp_traffic.remove(&sess_key).unwrap();
                let curr_sess = tcp_traffic.entry(sess_key).or_default();
                curr_sess.window.push(last_pack);

                if !closed_sess.outbound {
                    record(&shared, service, &closed_sess, &mut hs_times);
                }
                
                curr_sess.outbound = last_pack.from_vulnbox;
            }
            _ => (),
        }

        // Sweeps away inactive sessions
        if now - last_sweep >= SWEEP_EVERY_US {
            last_sweep = now;
            shared.lock().unwrap().t_end = now;  // Update webview slider
            let cutoff = now - IDLE_EVICT_US;
            tcp_traffic.retain(|key, sess| {
                let alive = sess.window.last().ts >= cutoff;
                if !alive && !sess.outbound {
                    record(&shared, key.1, sess, &mut hs_times);
                }
                alive
            });
        }
        
        queue.verdict(msg).unwrap();
    }

    for (key, sess) in tcp_traffic.iter() {
        if !sess.outbound{ record(&shared, key.1, sess, &mut hs_times); }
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

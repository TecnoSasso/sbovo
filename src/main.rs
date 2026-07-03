use std::collections::HashMap;
use std::collections::BTreeSet;
use std::collections::hash_map::Entry;
use std::cmp::min;
use std::mem::swap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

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

// --- Regole nft gestite direttamente dal programma (niente piu' config manuale a mano) ---
const GAME_IFACE: &str = "game";
const NFQUEUE_NUM: u16 = 1;
const NFT_TABLE: &str = "sbovo_rt";
const NFT_SET: &str = "monitored";  // named set nft con le porte attualmente monitorate
// All'avvio nessun servizio e' monitorato: le porte si aggiungono/tolgono a runtime dal
// frontend (POST/DELETE /service), che aggiorna sia questo set nft sia Shared.monitored.

/*

Proxy   : SYN
Vulnbox : SYN ACK
Proxy   : ACK

Vulnbox : PSH  <--
Proxy   : ACK
Proxy   : PSH  <--

*/

#[derive(Clone, Copy, Default)]
struct FentPacket {
    ts: i64,
    tcp_flags: u8,
    from_vulnbox: bool,
    has_data: bool,
    has_flag: bool,
}


#[derive(Default)]
struct Window {
    buf: [FentPacket; 4],
    len: usize,
}


impl Window {
    fn push(&mut self, pack: FentPacket) {
        if self.len < 4 {
            self.buf[self.len] = pack;
            self.len += 1;
        } else {
            self.buf.copy_within(1..4, 0);  // Shift, discard oldest
            self.buf[3] = pack;
        }
    }
    fn last(&self) -> FentPacket {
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
    flag_out_delta: Option<i64>,
    tail_vulnbox: Vec<u8>,  // For cross packet flag
    tail_client: Vec<u8>,
    fin_vulnbox: bool,
    fin_client: bool,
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
            flag_out_delta: None,
            tail_vulnbox: Vec::new(),
            tail_client: Vec::new(),
            fin_vulnbox: false,
            fin_client: false,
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


const FLAG_TAIL: usize = 31;  // For cross packet flags
fn update_flag_tail(tail: &mut Vec<u8>, payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let mut combined = std::mem::take(tail);
    combined.extend_from_slice(payload);
    let found = is_flag(&combined);
    let start = combined.len().saturating_sub(FLAG_TAIL);
    *tail = combined[start..].to_vec();
    found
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
    let from_vulnbox = ip_pack.get_source() == VULNBOX;

    let curr_sess = match tcp_traffic.entry(sess_key) {
        Entry::Occupied(e) => e.into_mut(),
        Entry::Vacant(e) => {
            let sess = e.insert(FentSession::default());
            if flags.is_syn() && !flags.is_ack() {
                sess.outbound = from_vulnbox;
            }
            sess
        }
    };

    let tail = if from_vulnbox { &mut curr_sess.tail_vulnbox } else { &mut curr_sess.tail_client };
    let has_flag = update_flag_tail(tail, payload);

    let fent_pack = FentPacket {
        ts,
        tcp_flags: flags,
        from_vulnbox,
        has_data: !payload.is_empty(),
        has_flag,
    };
    curr_sess.window.push(fent_pack);

    if flags.is_fin() {
        if from_vulnbox { curr_sess.fin_vulnbox = true; } else { curr_sess.fin_client = true; }
    }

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
    let last = sess.window.last();

    if last.tcp_flags.is_rst() {
        return 1;
    }

    if sess.fin_vulnbox && sess.fin_client {
        return 1;
    }

    // Session reuse for some sht
    if last.tcp_flags.is_syn() && !last.tcp_flags.is_ack() {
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
    pub median_hs: HashMap<u16, i64>,          // Port -> mediana handshake (us), assente = nessun dato ancora
    pub flag_in: HashMap<u16, u64>,            // Port -> flag in sessions
    pub flag_out: HashMap<u16, u64>,           // Port -> flag out sessions
    pub flag_out_blocked: HashMap<u16, u64>,   // Port -> flag out bloccati (sempre popolato, anche senza RTT)
    pub t_start: i64,                          // ts first seen packet
    pub t_end: i64,                            // ts of last seen packet
    pub threshold: HashMap<u16, i64>,          // Port -> soglia (us), assente = mai bloccare
    pub monitored: BTreeSet<u16>,              // Porte attive (con regola nft installata)
}


fn record(shared: &Mutex<Shared>, service: u16, sess: &FentSession, hs_times: &mut HashMap<u16, Vec<i64>>) {
    let has_turn = sess.min_turn != i64::MAX;
    let has_hs = sess.handshake_time >= 0;
    if !has_turn && !has_hs && !sess.flag_in && !sess.flag_out && !sess.flag_out_blocked {
        return;
    }

    let mut sbox = shared.lock().unwrap();

    let times = hs_times.entry(service).or_default();
    if has_hs {
        times.push(sess.handshake_time);
    }
    if !times.is_empty() {
        times.sort_unstable();
        sbox.median_hs.insert(service, times[times.len() / 2]);
    }

    let median = sbox.median_hs.get(&service).copied();
    let delta = sess.flag_out_delta.or_else(|| {
        if has_turn { median.map(|m| sess.min_turn - m) } else { None }
    });
    if let Some(d) = delta {
        let mask = (sess.flag_in as u8) | ((sess.flag_out as u8) << 1) | ((sess.flag_out_blocked as u8) << 2);
        let ts = sess.window.last().ts;
        sbox.service_rtt.entry(service).or_default().push((d, mask, ts));
    }

    if sess.flag_in {
        *sbox.flag_in.entry(service).or_default() += 1;
    }
    if sess.flag_out {
        *sbox.flag_out.entry(service).or_default() += 1;
    }
    if sess.flag_out_blocked {
        *sbox.flag_out_blocked.entry(service).or_default() += 1;
    }
}


fn process(shared: Arc<Mutex<Shared>>){
    let mut queue = Queue::open().unwrap();
    queue.bind(NFQUEUE_NUM).expect("Failed to bind to nfqueue");

    let mut tcp_traffic: HashMap<SessionKey, FentSession> = HashMap::new();

    let mut i: u64 = 0;
    let mut last_sweep: i64 = 0;
    let mut first_pkt = true;
    let mut t_last: i64 = 0;
    let mut hs_times: HashMap<u16, Vec<i64>> = HashMap::new();

    while let Ok(mut msg) = queue.recv() {

        let payload = msg.get_payload();

        // timestamp NFQUEUE kernel time (rip precision :/)
        let nfqa_ts = msg.get_timestamp().unwrap_or({
            println!("No kernel timestamp");
            std::time::SystemTime::now()
        });


        let ip_pack = Ipv4Packet::new(&payload).expect("Failed to extract ip packet");
        let ts = nfqa_ts.duration_since(UNIX_EPOCH).unwrap().as_micros() as i64;

        // Actually taking care of the packet
        i += 1;
        if i % 100 == 0 {
            println!("{} K packets", i as f64 / 1_000.0);
            println!("{:?} threshold for now", shared.lock().unwrap().threshold);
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
                        let sbox = shared.lock().unwrap();
                        let threshold = sbox.threshold.get(&service).copied();
                        let median = sbox.median_hs.get(&service).copied();
                        drop(sbox);

                        match (median, curr_sess.min_turn != i64::MAX) {
                            (Some(median), true) => {
                                let delta = curr_sess.min_turn - median;
                                curr_sess.flag_out_delta = Some(delta);
                                if delta > threshold.unwrap_or(i64::MAX) {
                                    curr_sess.flag_out_blocked = true;
                                    msg.set_verdict(Verdict::Drop);
                                } else {
                                    curr_sess.flag_out = true;
                                }
                            }
                            _ => { curr_sess.flag_out = true; }
                        }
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



// ---------------------- FROM THIS POINT ON IS CLAUDE TERRITORY ----------------------



// Il kernel popola NFQA_TIMESTAMP in uno skb solo se qualcosa ha gia' attivato il
// time-stamping RX (net_enable_timestamp(), interruttore globale non per-processo).
// Verificato sul campo: un semplice socket con SO_TIMESTAMP (anche tenuto vivo, anche
// da un processo esterno indipendente durante il test) *non* basta - NFQA_TIMESTAMP
// resta sempre assente. Il fix realmente testato e funzionante e' quello che usa
// chiunque si scontri con questo problema di NFQUEUE: un vero listener a pacchetti
// (AF_PACKET) sull'interfaccia, esattamente cio' che fa tcpdump. Lo teniamo in
// background solo per l'effetto collaterale, senza leggerne l'output.
static TCPDUMP_TIMESTAMP_PID: Mutex<Option<std::process::Child>> = Mutex::new(None);

fn enable_kernel_skb_timestamps() {
    use std::process::{Command, Stdio};

    let child = Command::new("tcpdump")
        .args(["-i", GAME_IFACE, "-w", "/dev/null", "-n"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    match child {
        Ok(c) => {
            println!("tcpdump avviato su {GAME_IFACE} (pid {}) solo per attivare il timestamping kernel", c.id());
            *TCPDUMP_TIMESTAMP_PID.lock().unwrap() = Some(c);
        }
        Err(e) => {
            eprintln!("Impossibile avviare tcpdump: {e} (niente timestamp kernel, resta il fallback SystemTime::now())");
        }
    }
}

fn stop_kernel_skb_timestamps() {
    if let Some(mut child) = TCPDUMP_TIMESTAMP_PID.lock().unwrap().take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

// --- Gestione regole nft: il programma installa da solo cio' che gli serve all'avvio
// e lo toglie alla chiusura, cosi' non serve piu' toccare a mano iptables/nft sulla vulnbox.
fn nft_apply(script: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(script.as_bytes())?;
    let status = child.wait()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("nft e' uscito con {status}")));
    }
    Ok(())
}

/// Script nft della nostra tabella: due chain che accodano il traffico su `game` verso la
/// queue, filtrando sul named set `@monitored` (che parte VUOTO: nessun servizio attivo
/// finche' non lo si aggiunge dal frontend, add_service_nft).
///
/// Le priority sono scelte per (1) vedere l'IP REALE del vulnbox (10.60.7.1) in entrambe le
/// direzioni — altrimenti `from_vulnbox` sarebbe sempre falso e nessun RTT/handshake verrebbe
/// mai calcolato — e (2) NON collidere con le chain di firegex:
///   - ingresso = `dstnat - 10`  -> PRIMA del DNAT (prerouting): dst/dport ancora originali
///                (10.60.7.1:porta, non l'IP del container). firegex sta a raw-7/-8/-10, prima.
///   - uscita   = `srcnat + 15`  -> DOPO lo SNAT/un-NAT (postrouting): sorgente gia' ripristinata
///                a 10.60.7.1. firegex sta a srcnat+7/+8/+10, quindi +15 e' subito dopo di lui
///                (a +10 avremmo colliso con firegex `postrouting_porthijack`).
fn table_script() -> String {
    format!(
        r#"table ip {table} {{
    set {set} {{
        type inet_service
    }}
    chain ingresso {{
        type filter hook prerouting priority dstnat - 10; policy accept;
        iifname "{iface}" tcp dport 22 accept
        iifname "{iface}" tcp sport 22 accept
        iifname "{iface}" tcp dport @{set} queue num {queue} bypass
        iifname "{iface}" tcp sport @{set} queue num {queue} bypass
    }}
    chain uscita {{
        type filter hook postrouting priority srcnat + 15; policy accept;
        oifname "{iface}" tcp dport 22 accept
        oifname "{iface}" tcp sport 22 accept
        oifname "{iface}" tcp dport @{set} queue num {queue} bypass
        oifname "{iface}" tcp sport @{set} queue num {queue} bypass
    }}
}}
"#,
        table = NFT_TABLE, set = NFT_SET, iface = GAME_IFACE, queue = NFQUEUE_NUM,
    )
}

/// (Ri)installa la tabella da zero: cancella l'eventuale residua e la ricrea (set vuoto).
fn install_table() -> std::io::Result<()> {
    // il delete toglie un residuo di un run precedente terminato male (kill -9 salta il teardown);
    // fallisce silenziosamente se la tabella non c'e'.
    let _ = std::process::Command::new("nft")
        .args(["delete", "table", "ip", NFT_TABLE])
        .status();
    nft_apply(&table_script())
}

/// True se la nostra tabella nft esiste attualmente nel kernel.
fn nft_table_exists() -> bool {
    std::process::Command::new("nft")
        .args(["list", "table", "ip", NFT_TABLE])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn setup_nft() {
    if let Err(e) = install_table() {
        eprintln!("Impossibile installare la tabella nft: {e}");
        std::process::exit(1);
    }
    println!("Tabella nft installata: table ip {NFT_TABLE} (set {NFT_SET} vuoto), iface {GAME_IFACE}, queue {NFQUEUE_NUM}");
}

fn teardown_nft() {
    let _ = std::process::Command::new("nft")
        .args(["delete", "table", "ip", NFT_TABLE])
        .status();
    println!("Regole nft rimosse (table ip {NFT_TABLE}).");
}

/// Watchdog di convivenza: se un flush esterno (restart del container firegex, reset della
/// vulnbox, reload manuale del ruleset...) cancella la nostra tabella, la ricrea e ri-aggiunge
/// tutte le porte in Shared.monitored. Non entra in guerra con firegex: firegex gestisce solo
/// la sua tabella `inet firegex` e non cancella la nostra di continuo, quindi questo scatta
/// solo dopo un vero flush, non a ogni giro.
fn nft_watchdog(shared: Arc<Mutex<Shared>>) {
    loop {
        thread::sleep(Duration::from_secs(7));
        if nft_table_exists() {
            continue;
        }
        eprintln!("Watchdog: tabella {NFT_TABLE} sparita (flush esterno?), la ricreo...");
        if let Err(e) = install_table() {
            eprintln!("Watchdog: impossibile ricreare la tabella: {e}");
            continue;
        }
        // ri-aggiunge le porte monitorate (Shared.monitored e' la source of truth in memoria)
        let ports: Vec<u16> = shared.lock().unwrap().monitored.iter().copied().collect();
        for p in &ports {
            if let Err(e) = add_service_nft(*p) {
                eprintln!("Watchdog: impossibile ri-aggiungere la porta {p}: {e}");
            }
        }
        println!("Watchdog: tabella ricreata, {} porte ripristinate: {ports:?}", ports.len());
    }
}

/// Aggiunge una porta al set `@monitored`: da questo momento il suo traffico su `game`
/// viene messo in coda. Chiamata dal server HTTP quando aggiungi un servizio dal frontend.
pub fn add_service_nft(port: u16) -> std::io::Result<()> {
    let status = std::process::Command::new("nft")
        .args(["add", "element", "ip", NFT_TABLE, NFT_SET, &format!("{{ {port} }}")])
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("nft add element per la porta {port} e' uscito con {status}")));
    }
    println!("Servizio aggiunto: porta {port} ora monitorata");
    Ok(())
}

/// Toglie una porta dal set `@monitored`: il suo traffico smette di essere intercettato.
pub fn remove_service_nft(port: u16) -> std::io::Result<()> {
    let status = std::process::Command::new("nft")
        .args(["delete", "element", "ip", NFT_TABLE, NFT_SET, &format!("{{ {port} }}")])
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("nft delete element per la porta {port} e' uscito con {status}")));
    }
    println!("Servizio rimosso: porta {port} non piu' monitorata");
    Ok(())
}

fn main() {
    setup_nft();

    ctrlc::set_handler(|| {
        teardown_nft();
        stop_kernel_skb_timestamps();
        std::process::exit(0);
    }).expect("Impossibile registrare l'handler di chiusura (Ctrl+C/SIGTERM)");

    enable_kernel_skb_timestamps();
    let shared = Arc::new(Mutex::new(Shared::default()));

    let reader = shared.clone();
    thread::spawn(move || process(reader));

    // watchdog: mantiene viva la nostra tabella nft anche se firegex/reset la cancellano
    let guard = shared.clone();
    thread::spawn(move || nft_watchdog(guard));

    server::serve(shared, "127.0.0.1:3767");
}

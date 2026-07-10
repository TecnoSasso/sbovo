use std::collections::HashMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::mem::swap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod server;

use nfq_updated::{Queue, Verdict};

use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::Packet;

use std::sync::mpsc::{channel, Sender};
use std::sync::atomic::{AtomicUsize, Ordering};

// pkappa2 a cui segnalare i flussi con fingerprint RTT. host:porta per una connessione TCP
// diretta: due sole chiamate HTTP non giustificano reqwest/tokio. Indirizzo PUBBLICO: dal
// vulnbox la rete-strumenti del team (10.81.x) NON e' raggiungibile via wireguard.
const API_ADDR: &str = "[REDACTED_PUBLIC_IP]";
// Nomi dei due mark su pkappa2: DEVONO avere il prefisso `mark/`. Creati una volta all'avvio.
const MARK_ATTACK: &str = "mark/ATTACKER";
const MARK_CHECKER: &str = "mark/CHECKER";
// Limite di thread di tagging concorrenti (ognuno puo' restare in retry ~1 min): evita di
// accumularne migliaia sotto flood.
static TAG_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

type SessionKey = (Ipv4Addr, u16, Ipv4Addr, u16);
const IDLE_EVICT_US: i64 = 5 * 60 * 1_000_000;  // 5 min
const SWEEP_EVERY_US: i64 = 10 * 1_000_000;  // 10 sec
const VULNBOX: Ipv4Addr = Ipv4Addr::new(10, 60, 7, 1);

const GAME_IFACE: &str = "game";
const NFQUEUE_NUM: u16 = 1;
const NFT_TABLE: &str = "sbovo_rt";
const NFT_SET: &str = "monitored";

/*

Proxy   : SYN
Vulnbox : SYN ACK
Proxy   : ACK

Vulnbox : PSH  <--
Proxy   : ACK
Proxy   : PSH  <--

*/

// --- Correlazione con i timestamp del kernel (Fix A) ---------------------------------
// NFQUEUE non espone NFQA_TIMESTAMP per i pacchetti generati in locale (skb con
// mono_delivery_time / EDT): get_timestamp() torna None e si finirebbe su
// SystemTime::now() preso in userspace, sporcato dalla latenza NFQUEUE->userspace.
// Fix A: un thread AF_PACKET+SO_TIMESTAMPNS su `game` timbra in kernel ENTRAMBE le
// direzioni con CLOCK_REALTIME (verificato: anche l'egress locale). Ogni pacchetto viene
// identificato da una firma stabile (uguale ai due lati del wire) e il suo timestamp
// kernel viene messo in una mappa condivisa; il datapath NFQUEUE la interroga per firma.
// Firma = campi immutabili tra i due punti di osservazione (prerouting pre-DNAT lato
// ingresso, postrouting post-SNAT lato uscita: in entrambi i casi l'IP reale 10.60.7.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
struct PktSig {
    src: u32,
    dst: u32,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    plen: u16,
}

/// firma -> timestamp kernel in microsecondi (CLOCK_REALTIME), popolata dal thread AF_PACKET.
type TsMap = HashMap<PktSig, i64>;

fn pkt_sig(ip: &Ipv4Packet, tcp: &TcpPacket) -> PktSig {
    PktSig {
        src: u32::from(ip.get_source()),
        dst: u32::from(ip.get_destination()),
        sport: tcp.get_source(),
        dport: tcp.get_destination(),
        seq: tcp.get_sequence(),
        ack: tcp.get_acknowledgement(),
        flags: tcp.get_flags(),
        plen: tcp.payload().len() as u16,
    }
}

/// Timestamp kernel per questa firma se il tap AF_PACKET l'ha gia' visto, altrimenti il
/// fallback userspace passato (anch'esso CLOCK_REALTIME: nessuna mescolanza di clock).
fn ts_lookup(map: &Mutex<TsMap>, sig: &PktSig, fallback: i64) -> i64 {
    map.lock().unwrap().get(sig).copied().unwrap_or(fallback)
}

#[derive(Clone, Copy, Default)]
struct FentPacket {
    ts: i64,          // fallback userspace realtime (µs), per bookkeeping/UI/sweep
    sig: PktSig,      // per risolvere il timestamp kernel dalla TsMap al momento della misura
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
    last_vulnbox_psh: Option<(PktSig, i64)>,  // (firma, wall fallback) dell'ultimo dato dal vulnbox
    outbound: bool,
    flag_in: bool,
    flag_out: bool,
    flag_out_blocked: bool,
    tagged: bool,           // attacco gia' segnalato al tool di analisi (dedup: una volta per sessione)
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
            last_vulnbox_psh: None,
            outbound: false,
            flag_in: false,
            flag_out: false,
            flag_out_blocked: false,
            tagged: false,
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
    tcp_traffic: &mut HashMap<SessionKey, FentSession>, ip_pack: &Ipv4Packet, wall: i64,
    tsmap: &Mutex<TsMap>) -> Option<SessionKey> {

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
    let sig = pkt_sig(ip_pack, &tcp_pack);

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
        ts: wall,
        sig,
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
            // p2 = SYN-ACK (egress), p3 = ACK (ingress): timestamp kernel dal tap AF_PACKET
            // (fallback al wall di dispatch se il tap non l'ha ancora visto). Stesso clock.
            let p2ts = ts_lookup(tsmap, &p2.sig, p2.ts);
            let p3ts = ts_lookup(tsmap, &p3.sig, p3.ts);
            curr_sess.handshake_time = p3ts - p2ts;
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

/// Ritorna true se questo pacchetto ha prodotto un nuovo minimo di RTT (min_turn migliorato):
/// e' l'unico momento in cui vale la pena rivalutare la soglia per il fingerprint.
fn update_rtt(sess: &mut FentSession, tsmap: &Mutex<TsMap>) -> bool {
    let pack = sess.window.last();
    if !pack.has_data {
        return false;
    }

    if pack.from_vulnbox {
        // rimanda la risoluzione: il timestamp kernel dell'egress arriva dal tap solo DOPO
        // che NFQUEUE ha rilasciato il pacchetto. Conserva firma + fallback wall.
        sess.last_vulnbox_psh = Some((pack.sig, pack.ts));
    }
    else if let Some((srv_sig, srv_wall)) = sess.last_vulnbox_psh.take() {
        // ora l'egress e' stato trasmesso e timbrato: risolvi entrambi i lati in kernel-time.
        let t_srv = ts_lookup(tsmap, &srv_sig, srv_wall);   // dato dal vulnbox (egress)
        let t_cli = ts_lookup(tsmap, &pack.sig, pack.ts);   // risposta client (ingress)
        let turn = t_cli - t_srv;
        if turn >= 0 && turn < sess.min_turn {               // scarta campioni incoerenti
            sess.min_turn = turn;
            return true;
        }
    }
    false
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


/// Crea i due mark su pkappa2 all'avvio (idempotente: se esistono gia', risponde
/// "tag already exists" e lo ignoriamo). Un mark accetta SOLO un filtro `id:` come
/// definizione: usiamo un id inesistente cosi' partono vuoti e mark_add li riempie.
fn ensure_marks() {
    for (name, color) in [(MARK_ATTACK, "%23F44336"), (MARK_CHECKER, "%234CAF50")] {
        let path = format!("/api/tags?name={}&color={color}", url_encode(name));
        match http("PUT", &path, None, Some(b"id:99999999999")) {
            Ok(b) if b.trim().is_empty() || b.contains("already exists") => {}
            Ok(b) => eprintln!("creazione mark {name}: {}", b.trim()),
            Err(e) => eprintln!("creazione mark {name} fallita (pkappa2 irraggiungibile?): {e}"),
        }
    }
}

/// Worker in background: riceve (client_port, service_port, tag) e fa le chiamate HTTP fuori
/// dalla hot path di NFQUEUE (che non deve mai bloccarsi in attesa della rete). Il datapath
/// invia sul canale e prosegue subito. pkappa2 indicizza i pcap con ~10s di ritardo, quindi
/// ogni tag viene ritentato in un thread dedicato (con cap di concorrenza).
fn spawn_tagger() -> Sender<(u16, u16, &'static str)> {
    let (tx, rx) = channel::<(u16, u16, &'static str)>();
    thread::spawn(move || {
        ensure_marks();  // crea i due mark una volta sola
        for (client_port, service_port, tag) in rx {
            if TAG_INFLIGHT.load(Ordering::Relaxed) >= 64 {
                eprintln!("tag {tag} saltato (troppi tag in coda)");
                continue;
            }
            TAG_INFLIGHT.fetch_add(1, Ordering::Relaxed);
            let spawned = thread::Builder::new().stack_size(64 * 1024).spawn(move || {
                // ~10s di lag d'indicizzazione: riprova prima di rinunciare (5 x 12s).
                for attempt in 0..5u32 {
                    if attempt > 0 { thread::sleep(Duration::from_secs(12)); }
                    match tag_stream(client_port, service_port, tag) {
                        Ok(()) => break,
                        Err(e) if attempt == 4 =>
                            eprintln!("tag {tag} fallito (cport {client_port} sport {service_port}): {e}"),
                        Err(_) => {}
                    }
                }
                TAG_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
            });
            if spawned.is_err() { TAG_INFLIGHT.fetch_sub(1, Ordering::Relaxed); }
        }
    });
    tx
}

/// url-encode application/x-www-form-urlencoded: spazio -> '+', il resto percent-encoded
/// (RFC 3986 unreserved a parte). Evita una dipendenza solo per questo.
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Estrae Results[0].Stream.ID dalla risposta JSON della search di pkappa2, il cui formato e'
/// {"Results":[{"Stream":{"ID":123,...},...},...]}. Il primo risultato e' il piu' recente.
/// Parsing mirato per non tirarci dietro un parser JSON completo.
fn extract_stream(json: &str) -> Option<u64> {
    let s = json.find("\"Stream\"")?;
    let rest = &json[s..];
    let k = rest.find("\"ID\"")?;
    let after = &rest[k + 4..];
    let colon = after.find(':')?;
    after[colon + 1..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()
}

/// Una richiesta HTTP/1.0 minimale su TcpStream. Ritorna il body della risposta (header
/// scartati). Timeout brevi: le chiamate non devono mai appendere il worker di tagging.
fn http(method: &str, path: &str, content_type: Option<&str>, body: Option<&[u8]>) -> std::io::Result<String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(API_ADDR)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    let mut req = format!("{method} {path} HTTP/1.0\r\nHost: {API_ADDR}\r\n");
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.map_or(0, |b| b.len())));
    stream.write_all(req.as_bytes())?;
    if let Some(b) = body {
        stream.write_all(b)?;
    }

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("").to_string())
}

/// Segnala a pkappa2 che il flusso (client_port -> service_port) va aggiunto al mark `tag`
/// (MARK_ATTACK o MARK_CHECKER): cerca lo stream corrispondente nell'ultimo minuto e ce lo
/// aggiunge. Ritorna Err se lo stream non e' (ancora) trovato -> il chiamante ritenta.
fn tag_stream(client_port: u16, service_port: u16, tag: &str) -> std::io::Result<()> {
    let filter = format!("cport:{client_port} and sport:{service_port} ltime:-1m:");

    // 1) SEARCH -> individua lo stream. pkappa2 vuole la query GREZZA nel body (NON
    //    `query=...` url-encoded, che verrebbe interpretato come testo della query e rifiutato).
    let resp = http("POST", "/api/search.json?page=0", None, Some(filter.as_bytes()))?;
    let stream = extract_stream(&resp)
        .ok_or_else(|| std::io::Error::other("stream non ancora indicizzato / non trovato"))?;

    // 2) MARK_ADD -> aggiunge lo stream al mark (creato all'avvio). Il nome ha il prefisso
    //    `mark/` e va url-encodato (lo '/' -> %2F). Su successo pkappa2 risponde body vuoto.
    let r = http(
        "PATCH",
        &format!("/api/tags?name={}&method=mark_add&stream={stream}", url_encode(tag)),
        None,
        None,
    )?;
    if !r.trim().is_empty() {
        return Err(std::io::Error::other(format!("mark_add: {}", r.trim())));
    }
    Ok(())
}


fn process(shared: Arc<Mutex<Shared>>, tsmap: Arc<Mutex<TsMap>>){
    let mut queue = Queue::open().unwrap();
    queue.bind(NFQUEUE_NUM).expect("Failed to bind to nfqueue");

    let mut tcp_traffic: HashMap<SessionKey, FentSession> = HashMap::new();

    let mut i: u64 = 0;
    let mut last_sweep: i64 = 0;
    let mut first_pkt = true;
    let mut t_last: i64 = 0;
    let mut hs_times: HashMap<u16, Vec<i64>> = HashMap::new();

    const KTS_LAG: usize = 32;
    let mut kts_hit: u64 = 0;
    let mut kts_tot: u64 = 0;
    let mut pending_kts: VecDeque<PktSig> = VecDeque::new();

    let tag_tx = spawn_tagger();

    while let Ok(mut msg) = queue.recv() {

        let payload = msg.get_payload();

        let ip_pack = Ipv4Packet::new(&payload).expect("Failed to extract ip packet");
        // fallback userspace

        // usato per bookkeeping/UI e quando il tap non ha (ancora) la firma.  // claude stuff
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as i64;

        // Actually taking care of the packet
        i += 1;
        if i % 100 == 0 {
            println!("{} K packets", i as f64 / 1_000.0);
            println!("{:?} threshold for now", shared.lock().unwrap().threshold);
            println!("kernel-ts: {}/{} pacchetti TCP con timestamp kernel (AF_PACKET)", kts_hit, kts_tot);
            kts_hit = 0;
            kts_tot = 0;
        }

        let sess_key = match dispatch_packet(&mut tcp_traffic, &ip_pack, wall, &tsmap) {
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
        let client_port = sess_key.3;
        t_last = now;

        // Copertura timestamp kernel: ingress subito (il tap RX lo vede prima di NFQUEUE),
        // egress in differita di KTS_LAG pacchetti (il tap TX lo vede dopo il rilascio).
        if last_pack.from_vulnbox {
            pending_kts.push_back(last_pack.sig);
        } else {
            kts_tot += 1;
            if tsmap.lock().unwrap().contains_key(&last_pack.sig) { kts_hit += 1; }
        }
        while pending_kts.len() > KTS_LAG {
            let s = pending_kts.pop_front().unwrap();
            kts_tot += 1;
            if tsmap.lock().unwrap().contains_key(&s) { kts_hit += 1; }
        }

        if first_pkt {
            first_pkt = false;
            shared.lock().unwrap().t_start = now;
        }

        // Fixing session end with the dispatched packet
        let status = is_session_ended(curr_sess);
        match status {
            0 => {  // Not ended
                let curr_sess = tcp_traffic.get_mut(&sess_key).unwrap();

                // flag entrante: non dipende dallo stato condiviso
                if last_pack.has_flag && !last_pack.from_vulnbox {
                    curr_sess.flag_in = true;
                }
                // sessione gia' bloccata: continua a droppare ogni flag in uscita successivo
                if last_pack.has_flag && last_pack.from_vulnbox && curr_sess.flag_out_blocked {
                    msg.set_verdict(Verdict::Drop);
                }

                // nuovo campione RTT (finche' la sessione non e' bloccata)
                let improved = if !curr_sess.flag_out_blocked {
                    update_rtt(curr_sess, &tsmap)
                } else { false };

                let flag_out_pkt = last_pack.has_flag && last_pack.from_vulnbox && !curr_sess.flag_out_blocked;
                // Leggiamo lo stato condiviso solo quando serve: su un flag in uscita da decidere,
                // oppure su un nuovo campione RTT di una sessione non ancora taggata. Cosi' non
                // lockiamo `shared` ad ogni pacchetto.
                if flag_out_pkt || (improved && !curr_sess.tagged) {
                    let sbox = shared.lock().unwrap();
                    let threshold = sbox.threshold.get(&service).copied();
                    let median = sbox.median_hs.get(&service).copied();
                    drop(sbox);

                    // Senza mediana o senza un campione RTT non abbiamo basi per decidere.
                    let delta = match (median, curr_sess.min_turn != i64::MAX) {
                        (Some(m), true) => Some(curr_sess.min_turn - m),
                        _ => None,
                    };
                    let over = delta.is_some_and(|d| d > threshold.unwrap_or(i64::MAX));

                    if !curr_sess.tagged && delta.is_some() {
                        curr_sess.tagged = true;
                        let tag = if over { MARK_ATTACK } else { MARK_CHECKER };
                        let _ = tag_tx.send((client_port, service, tag));
                    }

                    // Decisione di blocco, solo sul flag in uscita.
                    if flag_out_pkt {
                        match delta {
                            Some(d) => {
                                curr_sess.flag_out_delta = Some(d);   // congela il delta della decisione
                                if over {
                                    curr_sess.flag_out_blocked = true;
                                    msg.set_verdict(Verdict::Drop);
                                } else {
                                    curr_sess.flag_out = true;
                                }
                            }
                            // niente basi per decidere: meglio lasciar passare che bloccare alla cieca
                            None => { curr_sess.flag_out = true; }
                        }
                    }
                }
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



// Fix A: sorgente di timestamp kernel via AF_PACKET + SO_TIMESTAMPNS su `game`.
//
// Perche' non NFQA_TIMESTAMP: NFQUEUE NON esporta il timestamp per gli skb generati in
// locale (mono_delivery_time / EDT), quindi ogni pacchetto in USCITA dal vulnbox (SYN-ACK,
// dati, flag) tornerebbe con get_timestamp()==None -> fallback SystemTime::now() preso in
// userspace, contaminato dalla latenza NFQUEUE->userspace (jitter di scheduling, ordine di
// grandezza dell'RTT che si vuole misurare).
//
// Un socket AF_PACKET con SO_TIMESTAMPNS timbra invece in kernel ENTRAMBE le direzioni in
// CLOCK_REALTIME: l'egress viene timbrato al tap TX (dev_queue_xmit_nit -> il delivery-time
// mono viene sostituito con ktime_get_real). Verificato sul campo su questa vulnbox: sia IN
// che OUT arrivano con timestamp wall-clock ~now. Il setsockopt attiva anche il netstamp
// globale, quindi questo thread rimpiazza in toto il vecchio trucco `tcpdump -w /dev/null`.
//
// Nota GSO/TSO: per grossi burst in uscita il tap vede lo skb aggregato mentre NFQUEUE ne
// vede i segmenti -> la firma non combacia e quei (pochi) pacchetti ricadono sul wall. I
// pacchetti che contano (flag, handshake, risposte piccole) non sono GSO e combaciano; il
// log "kernel-ts" mostra la copertura effettiva.
const ETH_P_ALL: u16 = 0x0003;

fn afpacket_timestamp_thread(iface: &str, map: Arc<Mutex<TsMap>>) {
    unsafe {
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, ETH_P_ALL.to_be() as i32);
        if fd < 0 {
            eprintln!("AF_PACKET socket fallita: {} (niente timestamp kernel, resta il fallback userspace)",
                std::io::Error::last_os_error());
            return;
        }
        let on: libc::c_int = 1;
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS,
            &on as *const _ as *const libc::c_void, 4) != 0 {
            eprintln!("SO_TIMESTAMPNS fallita: {}", std::io::Error::last_os_error());
            libc::close(fd);
            return;
        }
        // rcvbuf ampio: meno drop sotto carico (i drop = meno copertura, non dati sbagliati)
        let rcvbuf: libc::c_int = 8 * 1024 * 1024;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void, 4);

        let cname = match std::ffi::CString::new(iface) { Ok(c) => c, Err(_) => { libc::close(fd); return; } };
        let ifidx = libc::if_nametoindex(cname.as_ptr());
        if ifidx == 0 {
            eprintln!("if_nametoindex({iface}) fallita: {}", std::io::Error::last_os_error());
            libc::close(fd);
            return;
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ETH_P_ALL.to_be();
        sll.sll_ifindex = ifidx as i32;
        if libc::bind(fd, &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32) != 0 {
            eprintln!("bind AF_PACKET su {iface} fallita: {}", std::io::Error::last_os_error());
            libc::close(fd);
            return;
        }
        println!("Timestamp kernel: AF_PACKET+SO_TIMESTAMPNS su {iface} (idx {ifidx}), entrambe le direzioni");

        let mut buf = vec![0u8; 65536];   // capiente per eventuali skb GSO
        let mut ctrl = [0u8; 256];
        let mut since_evict: u64 = 0;
        loop {
            let mut from: libc::sockaddr_ll = std::mem::zeroed();
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = &mut from as *mut _ as *mut _;
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl.as_mut_ptr() as *mut _;
            msg.msg_controllen = ctrl.len() as _;

            let len = libc::recvmsg(fd, &mut msg, 0);
            if len < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) { continue; }
                eprintln!("recvmsg AF_PACKET: {e} (thread timestamp kernel terminato)");
                break;
            }
            let len = len as usize;

            // estrai SCM_TIMESTAMPNS (CLOCK_REALTIME)
            let mut kts_us: i64 = -1;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let c = &*cmsg;
                if c.cmsg_level == libc::SOL_SOCKET && c.cmsg_type == libc::SCM_TIMESTAMPNS {
                    let ts = &*(libc::CMSG_DATA(cmsg) as *const libc::timespec);
                    kts_us = ts.tv_sec as i64 * 1_000_000 + ts.tv_nsec as i64 / 1_000;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
            if kts_us < 0 { continue; }

            // `game` e' L3 (link/none): con SOCK_DGRAM i dati partono dall'header IP.
            let Some(ip) = Ipv4Packet::new(&buf[..len]) else { continue; };
            if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp { continue; }
            let Some(tcp) = TcpPacket::new(ip.payload()) else { continue; };
            let sig = pkt_sig(&ip, &tcp);

            let mut g = map.lock().unwrap();
            g.insert(sig, kts_us);
            since_evict += 1;
            if since_evict >= 8192 {
                since_evict = 0;
                let cutoff = kts_us - 10_000_000;   // tieni ~10s (copre il think-time)
                g.retain(|_, &mut v| v >= cutoff);
            }
        }
        libc::close(fd);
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
        std::process::exit(0);
    }).expect("Impossibile registrare l'handler di chiusura (Ctrl+C/SIGTERM)");

    let shared = Arc::new(Mutex::new(Shared::default()));

    // Fix A: thread che timbra in kernel (AF_PACKET+SO_TIMESTAMPNS) entrambe le direzioni su
    // `game` e popola la mappa firma->timestamp. Sostituisce il vecchio trucco tcpdump.
    let tsmap: Arc<Mutex<TsMap>> = Arc::new(Mutex::new(HashMap::new()));
    let tsmap_writer = tsmap.clone();
    thread::spawn(move || afpacket_timestamp_thread(GAME_IFACE, tsmap_writer));

    let reader = shared.clone();
    thread::spawn(move || process(reader, tsmap));

    // watchdog: mantiene viva la nostra tabella nft anche se firegex/reset la cancellano
    let guard = shared.clone();
    thread::spawn(move || nft_watchdog(guard));

    server::serve(shared, "127.0.0.1:3767");
}

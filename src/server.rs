//! Serve tre cose, tramite tiny_http (https://github.com/tiny-http/tiny-http — sincrona,
//! basata su thread, nessun runtime async: adatta a un traffico di poche persone alla volta):
//!   GET  /          -> la pagina HTML
//!   GET  /data       -> snapshot JSON {span,services:[{port,n,fin,fout,r,f,t}]}
//!   POST /threshold  -> body = intero (microsecondi) con la posizione del separatore;
//!                       aggiorna shared.threshold. Il client lo invia una volta al secondo.
//! fin/fout = # sessioni per porta che trasportavano un flag entrante / uscente.
//!
//! Dipendenza da aggiungere in Cargo.toml (nessun tokio richiesto):
//!   tiny_http = "0.12"
//!
//! NB1: `serve()` resta una fn sincrona, chiamabile direttamente da `main()` come prima.
//!      Internamente apre un piccolo pool di thread (WORKERS) che chiamano `server.recv()`
//!      in loop — così due client che arrivano nello stesso istante (es. pagina aperta +
//!      polling di /data e /threshold) non si bloccano a vicenda, senza bisogno di async.
//!
//! NB2: questo modulo presuppone che lo struct `Shared` abbia un campo
//!     `pub threshold: i64` (microsecondi, 0 = nessun separatore piazzato).
//!     Va aggiunto dove `Shared` è definito: questo file non lo dichiara.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::thread;

use tiny_http::{Header, Method, Response, Server};

use crate::Shared;

const MIN_CONNS: usize = 10; // ometti servizi con poche connessioni (porte effimere/rumore)
const WORKERS: usize = 4;    // thread che ascoltano in parallelo su server.recv()

/// Snapshot dallo stato condiviso -> JSON. Blocca brevemente per clonare i dati, poi calcola
/// la mediana di rtt_vp (Delta = turn_grezzo - mediana) fuori dal lock.
pub fn snapshot_json(shared: &Mutex<Shared>) -> String {
    let (mut by, median, fin_map, fout_map, t_start, t_end):
        (Vec<(u16, Vec<(i64, u8, i64)>)>, i64, _, _, i64, i64) = {
        let g = shared.lock().unwrap();
        (
            g.service_rtt.iter().map(|(&k, v)| (k, v.clone())).collect(),
            g.median_hs,
            g.flag_in.clone(),
            g.flag_out.clone(),
            g.t_start,
            g.t_end,
        )
    };

    by.sort_by(|a, b| b.1.len().cmp(&a.1.len()));

    let span = if t_start > 0 && t_end > t_start { (t_end - t_start) / 1_000_000 } else { 0 };
    let mut s = String::new();
    let _ = write!(s, "{{\"span\":{},\"services\":[", span);
    let mut first = true;
    for (port, turns) in &by {
        if turns.len() < MIN_CONNS { continue; }
        if !first { s.push(','); }
        first = false;
        let fin  = fin_map.get(port).copied().unwrap_or(0);
        let fout = fout_map.get(port).copied().unwrap_or(0);
        let _ = write!(s, "{{\"port\":{},\"n\":{},\"fin\":{},\"fout\":{},\"r\":[",
                       port, turns.len(), fin, fout);
        for (i, &(rtt, _, _)) in turns.iter().enumerate() {
            if i > 0 { s.push(','); }
            let _ = write!(s, "{:.3}", (rtt - median) as f64 / 1000.0);
        }
        s.push_str("],\"f\":[");
        for (i, &(_, mask, _)) in turns.iter().enumerate() {
            if i > 0 { s.push(','); }
            let _ = write!(s, "{}", mask);
        }
        s.push_str("],\"t\":[");
        for (i, &(_, _, ts)) in turns.iter().enumerate() {
            if i > 0 { s.push(','); }
            let elapsed = if t_start > 0 { (ts - t_start) / 1_000_000 } else { 0 };
            let _ = write!(s, "{}", elapsed.max(0));
        }
        s.push_str("]}");
    }
    s.push_str("]}");
    s
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("header non valido")
}

/// Gestisce una singola richiesta già ricevuta da `server.recv()`.
fn handle(shared: &Mutex<Shared>, mut request: tiny_http::Request) {
    let method = request.method().clone();
    // togliamo un'eventuale query string, es. "/data?x=1" -> "/data"
    let path = request.url().split('?').next().unwrap_or("/").to_string();

    if method == Method::Get && path == "/data" {
        let body = snapshot_json(shared);
        let resp = Response::from_string(body).with_header(header("Content-Type", "application/json"));
        let _ = request.respond(resp);
    } else if method == Method::Post && path == "/threshold" {
        let mut body = String::new();
        let _ = request.as_reader().read_to_string(&mut body);
        match body.trim().parse::<i64>() {
            Ok(us) => {
                shared.lock().unwrap().threshold = us;
                let resp = Response::from_string("ok").with_header(header("Content-Type", "text/plain"));
                let _ = request.respond(resp);
            }
            Err(_) => {
                let resp = Response::from_string("bad threshold")
                    .with_status_code(400u16)
                    .with_header(header("Content-Type", "text/plain"));
                let _ = request.respond(resp);
            }
        }
    } else {
        // GET / e qualunque altro path/metodo non riconosciuto -> pagina HTML
        let page = std::fs::read_to_string("/home/sasso/Documents/vscode/CyberChallenge/AD/sbovo/src/index.html").unwrap();
        let resp = Response::from_string(page).with_header(header("Content-Type", "text/html; charset=utf-8"));
        let _ = request.respond(resp);
    }
}

pub fn serve(shared: Arc<Mutex<Shared>>, addr: &str) {
    let server = match Server::http(addr) {
        Ok(s) => s,
        Err(e) => { eprintln!("Impossibile aprire {addr}: {e}"); return; }
    };
    let server = Arc::new(server);
    println!("Webview LIVE su http://{addr}/   (si aggiorna mentre legge · Ctrl-C per uscire)");

    let mut workers = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let server = Arc::clone(&server);
        let shared = Arc::clone(&shared);
        workers.push(thread::spawn(move || {
            loop {
                match server.recv() {
                    Ok(request) => handle(&shared, request),
                    Err(_) => break, // socket chiuso: il thread termina
                }
            }
        }));
    }
    for w in workers { let _ = w.join(); }
}
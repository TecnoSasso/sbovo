//! Serve tre cose, tramite tiny_http (https://github.com/tiny-http/tiny-http — sincrona,
//! basata su thread, nessun runtime async: adatta a un traffico di poche persone alla volta):
//!   GET    /          -> la pagina HTML
//!   GET    /data       -> snapshot JSON {span,services:[{port,n,fin,fout,foutb,r,f,t}]}
//!                       I servizi elencati sono quelli MONITORATI (con regola nft attiva).
//!   POST   /threshold?port=N -> body = intero (microsecondi) con la posizione del separatore
//!                       per il servizio sulla porta N; aggiorna shared.threshold[N].
//!   DELETE /threshold?port=N -> rimuove la soglia della porta N (torna a "mai bloccare"):
//!                       inviato dal client quando il separatore viene tolto dalla webview.
//!   POST   /service?port=N   -> inizia a monitorare la porta N: installa la regola nft
//!                       (crate::add_service_nft) e la aggiunge a shared.monitored.
//!   DELETE /service?port=N   -> smette di monitorare la porta N (rimuove regola nft + set).
//! fin/fout/foutb = # sessioni per porta con un flag entrante / uscente / uscente bloccato.
//! r = delta (min_turn - mediana_handshake) gia' congelato lato main.rs al momento della
//!     decisione: qui non va piu' ri-normalizzato con una mediana "attuale", altrimenti un
//!     punto potrebbe finire disegnato dal lato sbagliato del separatore rispetto a quando
//!     e' stata presa la decisione di blocco.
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
//!     `pub threshold: HashMap<u16, i64>` (porta -> microsecondi; porta assente = mai bloccare).
//!     Va aggiunto dove `Shared` è definito: questo file non lo dichiara.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::thread;

use tiny_http::{Header, Method, Response, Server};

use crate::Shared;

const MIN_CONNS: usize = 0; // ometti servizi con poche connessioni (porte effimere/rumore)
const WORKERS: usize = 4;    // thread che ascoltano in parallelo su server.recv()

/// Snapshot dallo stato condiviso -> JSON. Blocca brevemente per clonare i dati; il delta
/// (rtt_vp - mediana) e' gia' stato calcolato una volta per tutte lato main.rs, non va
/// ricalcolato qui.
pub fn snapshot_json(shared: &Mutex<Shared>) -> String {
    // I servizi mostrati sono quelli MONITORATI (con regola nft attiva): compaiono anche
    // se non hanno ancora dati. Ogni porta pesca le sue statistiche da service_rtt (vuote
    // se non e' ancora arrivato traffico utile).
    let (mut by, fin_map, fout_map, foutb_map, threshold_map, t_start, t_end):
        (Vec<(u16, Vec<(i64, u8, i64)>)>, _, _, _, _, i64, i64) = {
        let g = shared.lock().unwrap();
        (
            g.monitored.iter()
                .map(|&p| (p, g.service_rtt.get(&p).cloned().unwrap_or_default()))
                .collect(),
            g.flag_in.clone(),
            g.flag_out.clone(),
            g.flag_out_blocked.clone(),
            g.threshold.clone(),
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
        let fin   = fin_map.get(port).copied().unwrap_or(0);
        let fout  = fout_map.get(port).copied().unwrap_or(0);
        let foutb = foutb_map.get(port).copied().unwrap_or(0);
        let _ = write!(s, "{{\"port\":{},\"n\":{},\"fin\":{},\"fout\":{},\"foutb\":{},\"th\":",
                       port, turns.len(), fin, fout, foutb);
        // th = soglia impostata per questo servizio, stesse unita' (ms, delta vs mediana) di "r"
        match threshold_map.get(port) {
            Some(&us) => { let _ = write!(s, "{:.3}", us as f64 / 1000.0); }
            None => s.push_str("null"),
        }
        s.push_str(",\"r\":[");
        for (i, &(delta, _, _)) in turns.iter().enumerate() {
            if i > 0 { s.push(','); }
            let _ = write!(s, "{:.3}", delta as f64 / 1000.0);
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

/// Estrae il parametro `port` dalla query string di una URL (es. "/x?port=1234" -> Some(1234)).
fn port_param(url: &str) -> Option<u16> {
    url.split('?').nth(1).and_then(|query| {
        query.split('&').find_map(|kv| {
            let mut it = kv.splitn(2, '=');
            if it.next()? == "port" { it.next()?.parse().ok() } else { None }
        })
    })
}

fn text(request: tiny_http::Request, code: u16, body: &str) {
    let resp = Response::from_string(body)
        .with_status_code(code)
        .with_header(header("Content-Type", "text/plain"));
    let _ = request.respond(resp);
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
    } else if path == "/threshold" && (method == Method::Post || method == Method::Delete) {
        // porta del servizio: passata come query string, es. "/threshold?port=1234"
        // POST   body=microsecondi -> imposta/aggiorna la soglia del separatore
        // DELETE                    -> rimuove la soglia (il servizio torna a "mai bloccare")
        let Some(port) = port_param(request.url()) else {
            return text(request, 400, "serve ?port=N");
        };

        if method == Method::Delete {
            shared.lock().unwrap().threshold.remove(&port);
            return text(request, 200, "ok (soglia rimossa)");
        }

        let mut body = String::new();
        let _ = request.as_reader().read_to_string(&mut body);
        match body.trim().parse::<i64>() {
            Ok(us) => {
                shared.lock().unwrap().threshold.insert(port, us);
                text(request, 200, "ok");
            }
            Err(_) => text(request, 400, "bad threshold (serve ?port=N e body=microsecondi)"),
        }
    } else if path == "/service" && (method == Method::Post || method == Method::Delete) {
        // POST /service?port=N   -> installa la regola nft e inizia a monitorare la porta N
        // DELETE /service?port=N -> rimuove la regola nft e smette di monitorare la porta N
        let Some(port) = port_param(request.url()) else {
            return text(request, 400, "serve ?port=N");
        };

        if method == Method::Post {
            // gia' monitorata: idempotente, non ri-aggiungo l'elemento nft
            if shared.lock().unwrap().monitored.contains(&port) {
                return text(request, 200, "ok (gia' attivo)");
            }
            match crate::add_service_nft(port) {
                Ok(()) => {
                    shared.lock().unwrap().monitored.insert(port);
                    text(request, 200, "ok");
                }
                Err(e) => text(request, 500, &format!("nft: {e}")),
            }
        } else {
            if !shared.lock().unwrap().monitored.contains(&port) {
                return text(request, 200, "ok (gia' inattivo)");
            }
            match crate::remove_service_nft(port) {
                Ok(()) => {
                    shared.lock().unwrap().monitored.remove(&port);
                    text(request, 200, "ok");
                }
                Err(e) => text(request, 500, &format!("nft: {e}")),
            }
        }
    } else {
        // GET / e qualunque altro path/metodo non riconosciuto -> pagina HTML
        let page = std::fs::read_to_string("./index.html").unwrap();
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
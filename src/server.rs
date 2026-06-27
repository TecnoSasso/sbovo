//! Server HTTP minimale (solo std) con webview RTT in stile --html del Python, ma LIVE: gira in
//! parallelo alla lettura dei pacchetti e la pagina fa polling di /data, aggiornandosi mentre la
//! cattura scorre (utile quando la sorgente sara' un socket/interfaccia vera). Serve due cose:
//!   GET /         -> la pagina (canvas, dropdown servizio, scala log/lin, separatori trascinabili)
//!   GET /data     -> snapshot JSON {services:[{port,n,fin,fout,r:[rtt_ms]}]} dallo stato condiviso
//! fin/fout = # sessioni per porta che trasportavano un flag entrante (client->vulnbox) / uscente
//! (vulnbox->client). NIENTE fingerprint HTTP. Binning e scelta lin/log avvengono nel browser.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crate::Shared;

const MIN_CONNS: usize = 10; // ometti i servizi con poche connessioni (porte effimere/rumore)

/// Snapshot dallo stato condiviso -> JSON. Blocca brevemente solo per clonare i dati, poi calcola
/// la mediana di rtt_vp e sottrae (Delta = turn_grezzo - mediana) fuori dal lock.
pub fn snapshot_json(shared: &Mutex<Shared>) -> String {
    let (mut by, mut hs, fin_map, fout_map, t_start, t_end):
        (Vec<(u16, Vec<(i64, u8, i64)>)>, Vec<i64>, _, _, i64, i64) = {
        let g = shared.lock().unwrap();
        (
            g.service_rtt.iter().map(|(&k, v)| (k, v.clone())).collect(),
            g.hs_times.clone(),
            g.flag_in.clone(),
            g.flag_out.clone(),
            g.t_start,
            g.t_end,
        )
    };
    let median = if hs.is_empty() {
        0
    } else {
        hs.sort_unstable();
        hs[hs.len() / 2]
    };
    by.sort_by(|a, b| b.1.len().cmp(&a.1.len())); // per numero di connessioni, decrescente

    // span = secondi fra il primo e l'ultimo pacchetto (per lo slider temporale)
    let span = if t_start > 0 && t_end > t_start { (t_end - t_start) / 1_000_000 } else { 0 };
    let mut s = String::new();
    let _ = write!(s, "{{\"span\":{},\"services\":[", span);
    let mut first = true;
    for (port, turns) in &by {
        if turns.len() < MIN_CONNS {
            continue;
        }
        if !first {
            s.push(',');
        }
        first = false;
        let fin = fin_map.get(port).copied().unwrap_or(0);
        let fout = fout_map.get(port).copied().unwrap_or(0);
        // r = Delta (ms) per connessione; f = flag-mask; t = secondi dal 1° pacchetto. Index-allineati.
        let _ = write!(s, "{{\"port\":{},\"n\":{},\"fin\":{},\"fout\":{},\"r\":[", port, turns.len(), fin, fout);
        for (i, &(rtt, _, _)) in turns.iter().enumerate() {
            if i > 0 { s.push(','); }
            let _ = write!(s, "{:.3}", (rtt - median) as f64 / 1000.0); // Delta in ms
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

fn send(mut st: impl Write, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = st.write_all(head.as_bytes());
    let _ = st.write_all(body);
}

pub fn serve(shared: Arc<Mutex<Shared>>, addr: &str) {
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Impossibile aprire {addr}: {e}");
            return;
        }
    };
    println!("Webview LIVE su http://{addr}/   (si aggiorna mentre legge · Ctrl-C per uscire)");

    for stream in listener.incoming() {
        let mut st = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut buf = [0u8; 1024];
        let n = st.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        if req.starts_with("GET /data") {
            send(&mut st, "application/json", snapshot_json(&shared).as_bytes());
        } else {
            send(&mut st, "text/html; charset=utf-8", HTML_PAGE.as_bytes());
        }
    }
}

const HTML_PAGE: &str = r##"<!doctype html><html lang="it"><head><meta charset="utf-8">
<title>RTT explorer (live)</title>
<style>
 :root{--bg:#0f1419;--panel:#161b22;--panel2:#1c232c;--bd:#2b333d;--fg:#d7dce2;--mut:#8b949e}
 body{font-family:system-ui,Arial,sans-serif;margin:16px;background:var(--bg);color:var(--fg)}
 #wrap{max-width:1180px;margin:auto}
 h2{margin:0 0 6px} .hint{color:var(--mut);font-size:13px;margin:6px 0}
 canvas{border:1px solid var(--bd);background:var(--panel);width:100%;cursor:crosshair;touch-action:none;border-radius:6px}
 .ctl{margin:10px 0;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
 select,button{font-size:14px;padding:5px 9px;background:var(--panel2);color:var(--fg);border:1px solid var(--bd);border-radius:6px}
 button{cursor:pointer} button:hover{background:#252e39}
 #scale{font-weight:600;border-color:#3b6ea5}
 #live{font-size:12px;color:#5ad19a}
 #time{flex:1;min-width:240px;accent-color:#3b6ea5;cursor:pointer}
 #timelbl{font-variant-numeric:tabular-nums;font-weight:600;min-width:108px;display:inline-block}
 .dotg{display:inline-block;width:9px;height:9px;border-radius:2px;vertical-align:-1px}
 .cluster{border:1px solid var(--bd);border-radius:8px;margin:8px 0;padding:8px 12px;background:var(--panel)}
 .cluster h3{margin:0;font-size:14px;font-weight:600}
 .sw{display:inline-block;width:12px;height:12px;border-radius:2px;margin-right:6px;vertical-align:-1px}
</style></head><body><div id="wrap">
<h2>RTT explorer <span id="live">● live</span></h2>
<div class="hint">Trascina una linea rossa per spostarla · <b>doppio-click su una linea</b> per rimuoverla · <b>doppio-click nel vuoto</b> per aggiungerla. Il pulsante <b>Scala</b> commuta l'asse X fra logaritmica e lineare. La pagina si aggiorna da sola mentre la cattura scorre. &nbsp;<span class="dotg" style="background:#3fb950"></span> flag-in &nbsp;<span class="dotg" style="background:#e85d5d"></span> flag-out (al loro RTT).</div>
<div class="ctl">
 Servizio: <select id="svc"></select>
 <button id="scale">Scala: logaritmica</button>
 <button id="add">+ separatore</button>
 <button id="reset">azzera separatori</button>
 <span id="info" class="hint"></span>
</div>
<div class="ctl">
 ⏱ Tempo: <input type="range" id="time" min="0" max="100" value="100" step="1">
 <span id="timelbl">dall'inizio</span>
 <button id="tlive">⏵ live</button>
</div>
<canvas id="cv" width="1140" height="340"></canvas>
<div id="clusters"></div>
</div>
<script>
let DATA = {services:[]};
const CLIP = 200;
const COLORS=['#5b8ff9','#f6a35c','#5ad19a','#e36d6d','#9b8bd4','#c79a72','#e58bc8','#9aa0a6','#d9d34e','#4ec9d6'];
const cv=document.getElementById('cv'), ctx=cv.getContext('2d');
const W=cv.width, H=cv.height, PAD={l:52,r:14,t:14,b:30}, B=200;
let si=0, scale='log', seps=[], sepsSorted=[], drag=-1, raf=0, bins=null, D=null;
let SPAN=0, TMAX=Infinity;  // TMAX=Infinity => tutto il tempo (live); altrimenti limite in secondi
const haveData=()=>DATA.services.length>0;
const svc=()=>DATA.services[si];
const optLabel=s=>{const f=(s.fin||0)+(s.fout||0); return `porta ${s.port} (n=${s.n})`+(f?` 🚩${s.fin||0}/${s.fout||0}`:'');};
const inTime=(s,i)=>TMAX===Infinity || ((s.t&&s.t[i]||0)<=TMAX); // connessione i entro la finestra temporale
function fmtElapsed(sec){ if(!isFinite(sec)) sec=SPAN; sec=Math.max(0,Math.round(sec));
  const h=Math.floor(sec/3600), m=Math.floor((sec%3600)/60), x=sec%60;
  return h>0?`+${h}h ${String(m).padStart(2,'0')}m`:(m>0?`+${m}m ${String(x).padStart(2,'0')}s`:`+${x}s`);}
// --- rimozione outlier: oltre Q±K·IQR, ma SOLO se sono una piccola frazione (sennò e' una moda reale) ---
// Soglia 10%: sui dati reali separa le code diffuse (~5%, codino fino a ~19s) dai servizi a spread
// reale (2222/4444 al ~20%, che NON vanno tagliati).
const OUT_K=3, OUT_MAXFRAC=0.10;
let CLIP_LO=-Infinity, CLIP_HI=Infinity;
const inClip=v=> v>=CLIP_LO && v<=CLIP_HI;
// una conn si TIENE se e' entro il clip OPPURE se trasporta un flag (i flag non si nascondono MAI)
const kept=(s,i)=> inClip(s.r[i]) || (s.f && s.f[i]);
function pctl(a,p){ if(!a.length)return NaN; const x=(a.length-1)*p, lo=Math.floor(x), hi=Math.ceil(x); return a[lo]+(a[hi]-a[lo])*(x-lo); }
function computeFences(){  // sui dati COMPLETI del servizio (indipendenti dallo slider) => asse stabile
  CLIP_LO=-Infinity; CLIP_HI=Infinity;
  if(!haveData()) return;
  const r=svc().r; if(r.length<20) return;            // troppo pochi per stimare
  const v=[...r].sort((a,b)=>a-b), q1=pctl(v,0.25), q3=pctl(v,0.75), iqr=q3-q1;
  if(iqr<=0) return;
  const lo=q1-OUT_K*iqr, hi=q3+OUT_K*iqr;
  let out=0; for(const x of v) if(x<lo||x>hi) out++;
  if(out>0 && out/v.length<=OUT_MAXFRAC){ CLIP_LO=lo; CLIP_HI=hi; } // pochi -> via; tanti -> tienili
}
const toAxis = ms => scale==='log' ? Math.log10(Math.max(ms,1e-3)) : ms;
const fromAxis = a => scale==='log' ? Math.pow(10,a) : a;
function dom(){
  const s=svc(), r=s.r, f=s.f||[]; let mx=0, mn=Infinity, mxFlag=0;
  for(let i=0;i<r.length;i++){ const v=r[i], fl=f[i]||0;
    if(!inClip(v)&&!fl)continue;                       // outlier NON-flag escluso dall'asse; i flag restano
    if(v>mx)mx=v; if(v>0&&v<mn)mn=v; if(fl&&v>mxFlag)mxFlag=v; }
  if(!isFinite(mn)) mn=1e-3;
  if(scale==='log'){ const lo=Math.log10(Math.max(mn,1e-3)); let hi=Math.log10(Math.max(mx,mn*1.001)); if(hi-lo<1e-6)hi=lo+1; return {lo,hi}; }
  let hi=Math.max(Math.min(CLIP, mx), mxFlag); if(hi<1e-3)hi=1e-3; return {lo:0,hi}; // linear: non tagliare i flag oltre CLIP
}
const x2px = ms => PAD.l + (toAxis(ms)-D.lo)/(D.hi-D.lo)*(W-PAD.l-PAD.r);
const px2ms = px => fromAxis(D.lo + (px-PAD.l)/(W-PAD.l-PAD.r)*(D.hi-D.lo));
const cssX = e => {const r=cv.getBoundingClientRect(); return (e.clientX-r.left)*(W/r.width);};
const binCenterMs = i => fromAxis(D.lo + (i+0.5)/B*(D.hi-D.lo));
function clusterOf(ms){let i=0;const ss=sepsSorted;while(i<ss.length&&ms>=ss[i])i++;return i;}
function recomputeBins(){
  if(!haveData()){bins=null;return;}
  // dom() resta su TUTTI i dati => asse X stabile mentre si riavvolge; i bin contano solo entro TMAX
  D=dom(); const s=svc(), r=s.r, span=D.hi-D.lo, c=new Array(B).fill(0);
  for(let i=0;i<r.length;i++){ if(!inTime(s,i)||!kept(s,i))continue; let bi=Math.floor((toAxis(r[i])-D.lo)/span*B); if(bi<0)bi=0; if(bi>=B)bi=B-1; c[bi]++; }
  bins=c;
}
function linTicks(){const hi=D.hi, raw=hi/8, mag=Math.pow(10,Math.floor(Math.log10(raw||1)));
  const n=raw/mag, step=(n<1.5?1:n<3?2:n<7?5:10)*mag, out=[];
  for(let v=0;v<=hi+1e-9;v+=step) out.push([v, step<1?v.toFixed(step<0.1?2:1):v.toFixed(0)]); return out;}
function logTicks(){const out=[]; for(let p=Math.floor(D.lo);p<=Math.ceil(D.hi);p++){const ms=Math.pow(10,p);
  out.push([ms, ms>=1?ms.toFixed(0):ms.toString()]);} return out;}
function drawCanvas(){
  ctx.clearRect(0,0,W,H);
  if(!bins){ ctx.fillStyle='#8b949e'; ctx.font='14px system-ui'; ctx.textAlign='center';
    ctx.fillText('in attesa di dati…', W/2, H/2); return; }
  const ph=H-PAD.t-PAD.b; let mx=1; for(const c of bins) if(c>mx)mx=c;
  const bw=(W-PAD.l-PAD.r)/B;
  for(let i=0;i<B;i++){ if(!bins[i])continue; const ci=clusterOf(binCenterMs(i));
    const x=PAD.l+i*bw, h=bins[i]/mx*ph;
    ctx.fillStyle=COLORS[ci%COLORS.length]; ctx.fillRect(x,PAD.t+ph-h,Math.max(1,bw-0.4),h);}
  ctx.font='11px monospace'; ctx.textAlign='center';
  for(const [ms,label] of (scale==='log'?logTicks():linTicks())){ const px=x2px(ms);
    if(px<PAD.l-1||px>W-PAD.r+1)continue;
    ctx.strokeStyle='#2b333d'; ctx.beginPath();ctx.moveTo(px,PAD.t);ctx.lineTo(px,PAD.t+ph);ctx.stroke();
    ctx.fillStyle='#8b949e'; ctx.fillText(label+'ms',px,H-9);}
  // puntini flag al loro RTT: VERDI = flag-in (riga in alto), ROSSI = flag-out (riga in basso); rispettano lo slider
  {const s=svc(), r=s.r, f=s.f||[];
   for(let i=0;i<r.length;i++){ const fl=f[i]||0; if(!fl||!inTime(s,i))continue;  // i flag NON si nascondono mai (niente inClip)
     const px=x2px(r[i]); if(px<PAD.l||px>W-PAD.r)continue;
     if(fl&1){ctx.fillStyle='#3fb950'; ctx.fillRect(px-1.5,PAD.t+4,3,3);}
     if(fl&2){ctx.fillStyle='#e85d5d'; ctx.fillRect(px-1.5,PAD.t+ph-7,3,3);}
   }}
  ctx.strokeStyle='#ff5b5b'; ctx.lineWidth=2; ctx.fillStyle='#ff7a7a';
  for(const sp of seps){const px=x2px(sp); ctx.beginPath();ctx.moveTo(px,PAD.t);ctx.lineTo(px,PAD.t+ph);ctx.stroke();
    ctx.fillText(sp<10?sp.toFixed(2):sp.toFixed(0), px, PAD.t+11);}
  ctx.lineWidth=1;
}
function computeClusters(){
  const s=svc(), ss=sepsSorted, K=ss.length+1, cl=Array.from({length:K},()=>({n:0,vals:[]}));
  for(let j=0;j<s.r.length;j++){ if(!inTime(s,j)||!kept(s,j))continue; const ms=s.r[j]; let k=0; while(k<ss.length&&ms>=ss[k])k++; cl[k].n++; cl[k].vals.push(ms); }
  return cl;
}
function med(a){ if(!a.length)return NaN; const b=[...a].sort((x,y)=>x-y); return b[b.length>>1]; }
function renderTables(){
  const info=document.getElementById('info'), div=document.getElementById('clusters');
  if(!haveData()){ info.textContent='nessun dato'; div.innerHTML=''; return; }
  const cl=computeClusters(), s=svc(), ss=sepsSorted, K=cl.length;
  const shown=cl.reduce((a,c)=>a+c.n,0);
  const fin=s.fin||0, fout=s.fout||0;  // totali (incluse le conn-flag SENZA turn, es. PUT singole)
  let fi=0, fo=0, nOut=0; const f=s.f||[];  // fi/fo = quante hanno un RTT (= puntini disegnati)
  for(let i=0;i<s.r.length;i++){ const fl=f[i]||0;
    if(!inClip(s.r[i]) && !fl){ nOut++; continue; }   // outlier NON-flag: nascosto. I flag non si nascondono mai.
    if(!inTime(s,i))continue; if(fl&1)fi++; if(fl&2)fo++; }
  const win = TMAX===Infinity ? `tutto (${fmtElapsed(SPAN)})` : `fino a ${fmtElapsed(TMAX)}`;
  info.textContent=`${shown}/${s.n} conn · ${K} segmenti · scala ${scale==='log'?'logaritmica':'lineare'}`+
    ` · ⏱ ${win} · 🚩 IN ${fin} / OUT ${fout} (con RTT: ${fi}/${fo})`+ (nOut?` · ⚠ ${nOut} outlier nascosti`:``);
  let html=''; let lo=0;
  for(let i=0;i<K;i++){const hi=i<ss.length?ss[i]:Infinity, c=cl[i], col=COLORS[i%COLORS.length];
    const m=med(c.vals);
    html+=`<div class="cluster"><h3><span class="sw" style="background:${col}"></span>`+
      `Segmento ${i+1}: ${lo.toFixed(2)} – ${hi===Infinity?'∞':hi.toFixed(2)} ms `+
      `&nbsp; n=${c.n} (${(100*c.n/(s.n||1)).toFixed(1)}%) &nbsp; mediana=${isNaN(m)?'-':m.toFixed(2)} ms</h3></div>`;
    lo=hi;
  }
  div.innerHTML=html;
}
function refresh(canvasOnly){ sepsSorted=[...seps].sort((a,b)=>a-b); drawCanvas(); if(!canvasOnly) renderTables(); }
function schedule(){ if(!raf) raf=requestAnimationFrame(()=>{raf=0; refresh(true);}); }
function syncDropdown(){
  const sel=document.getElementById('svc');
  const want = sel.selectedIndex>=0 ? sel.options[sel.selectedIndex].dataset.port : null;
  const ports = DATA.services.map(s=>String(s.port));
  const cur = Array.from(sel.options).map(o=>o.dataset.port);
  if(JSON.stringify(ports)!==JSON.stringify(cur)){
    sel.innerHTML='';
    DATA.services.forEach((s,i)=>{const o=document.createElement('option');o.value=i;o.dataset.port=s.port;
      o.textContent=optLabel(s); sel.appendChild(o);});
    let idx=DATA.services.findIndex(s=>String(s.port)===want); if(idx<0)idx=0;
    si=idx; sel.value=idx;
  } else {
    DATA.services.forEach((s,i)=>{ sel.options[i].textContent=optLabel(s); }); // aggiorna i conteggi live
  }
}
function updateTimeLbl(){ document.getElementById('timelbl').textContent =
  TMAX===Infinity ? `live · durata ${fmtElapsed(SPAN)}` : `${fmtElapsed(TMAX)} / ${fmtElapsed(SPAN)}`; }
async function poll(){
  try{ const r=await fetch('/data',{cache:'no-store'}); const nd=await r.json();
    DATA=nd; SPAN=nd.span||0; syncDropdown();
    if(si>=DATA.services.length) si=0;
    const timeEl=document.getElementById('time');
    timeEl.max = SPAN>0 ? SPAN : 100;
    if(TMAX===Infinity) timeEl.value = timeEl.max;  // in modalita' live segui la fine della cattura
    updateTimeLbl();
    computeFences(); recomputeBins(); refresh(false);
  }catch(e){}
}
cv.addEventListener('mousedown',e=>{const px=cssX(e); let best=-1,bd=7;
  for(let i=0;i<seps.length;i++){const d=Math.abs(x2px(seps[i])-px); if(d<bd){bd=d;best=i;}} drag=best;});
window.addEventListener('mousemove',e=>{if(drag<0||!haveData())return; let px=Math.max(PAD.l,Math.min(W-PAD.r,cssX(e)));
  seps[drag]=px2ms(px); schedule();});
window.addEventListener('mouseup',()=>{if(drag>=0){drag=-1; refresh(false);}});
cv.addEventListener('dblclick',e=>{if(!haveData())return; const px=cssX(e); let best=-1,bd=8;
  for(let i=0;i<seps.length;i++){const d=Math.abs(x2px(seps[i])-px); if(d<bd){bd=d;best=i;}}
  if(best>=0) seps.splice(best,1); else seps.push(px2ms(Math.max(PAD.l,Math.min(W-PAD.r,px))));
  refresh(false);});
document.getElementById('add').onclick=()=>{if(haveData()){seps.push(px2ms((PAD.l+W-PAD.r)/2)); refresh(false);}};
document.getElementById('reset').onclick=()=>{seps=[]; refresh(false);};
document.getElementById('scale').onclick=()=>{ scale = scale==='log'?'lin':'log';
  document.getElementById('scale').textContent = 'Scala: '+(scale==='log'?'logaritmica':'lineare');
  recomputeBins(); refresh(false); };
document.getElementById('svc').onchange=e=>{si=+e.target.value; seps=[]; computeFences(); recomputeBins(); refresh(false);};
const timeEl=document.getElementById('time');
timeEl.addEventListener('input',()=>{ TMAX = (+timeEl.value >= +timeEl.max-0.5) ? Infinity : +timeEl.value;
  updateTimeLbl(); recomputeBins(); refresh(false); });
document.getElementById('tlive').onclick=()=>{ TMAX=Infinity; timeEl.value=timeEl.max; updateTimeLbl(); recomputeBins(); refresh(false); };
poll(); setInterval(poll, 1000);
</script></body></html>
"##;

#!/usr/bin/env python3
"""
alert_dashboard.py -- full-screen live dashboard of SOMEGuard alerts, for demo screen recordings.

Runs on the notebook in place of alert_receiver.py. It listens for SOMEGuard's UDP alerts (port 5100)
and serves a self-contained web page that shows, in real time: a large MONITORING / UNDER ATTACK status
light, per-class detection counts, on-device inference latency, and a scrolling alert feed. Put a
browser window showing this page beside the CARLA --follow window and record both.

Only the Python standard library is used (no pip installs). Alerts are also appended to a log file.

Usage:
    python3 alert_dashboard.py                 # then open http://localhost:8080 full-screen (F11)
    python3 alert_dashboard.py --demo          # synthetic alerts, to preview the page without the bench
    python3 alert_dashboard.py --port 5100 --http-port 8080

Do not run alert_receiver.py at the same time: both bind UDP 5100.
"""
import argparse
import json
import os
import queue
import random
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLASSES = ["ErrorOnEvent", "ErrorOnError", "MissingRequest", "MissingResponse"]

STATE = {"alerts": [], "clients": set(), "lock": threading.Lock()}


def publish(alert):
    with STATE["lock"]:
        STATE["alerts"].append(alert)
        if len(STATE["alerts"]) > 500:
            STATE["alerts"] = STATE["alerts"][-500:]
        dead = []
        for q in STATE["clients"]:
            try:
                q.put_nowait(alert)
            except queue.Full:
                dead.append(q)
        for q in dead:
            STATE["clients"].discard(q)


PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SOMEGuard — live detection</title>
<style>
  :root{--info:#38bdf8;--warning:#f5a623;--critical:#ef4444;--ok:#22c55e;--bg:#0b0f17;--panel:#131a26;--line:#1f2a3a;--text:#e5edf7;--muted:#7d8da6}
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{height:100%}
  body{background:var(--bg);color:var(--text);font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
       display:flex;flex-direction:column;overflow:hidden}
  header{display:flex;align-items:center;gap:14px;padding:16px 22px;border-bottom:1px solid var(--line)}
  header .dot{width:12px;height:12px;border-radius:50%;background:var(--ok);box-shadow:0 0 12px var(--ok)}
  header h1{font-size:20px;font-weight:600;letter-spacing:.3px}
  header .sub{color:var(--muted);font-size:13px;margin-left:4px}
  header .live{margin-left:auto;color:var(--muted);font-size:13px}
  main{flex:1;display:grid;grid-template-columns:minmax(360px,1.1fr) 1.4fr;gap:18px;padding:18px;min-height:0}
  .left{display:flex;flex-direction:column;gap:18px;min-height:0}
  .status{flex:0 0 auto;border-radius:16px;padding:26px;border:1px solid var(--line);background:var(--panel);
          transition:background .25s,border-color .25s,box-shadow .25s}
  .status .label{font-size:13px;letter-spacing:2px;text-transform:uppercase;color:var(--muted)}
  .status .big{font-size:40px;font-weight:700;margin-top:8px;line-height:1.05}
  .status .meta{margin-top:10px;color:var(--muted);font-size:14px;min-height:20px}
  .status.attack{background:#1a0f12;border-color:var(--critical);box-shadow:0 0 0 1px var(--critical),0 0 40px rgba(239,68,68,.25)}
  .status.warn{background:#1a150c;border-color:var(--warning);box-shadow:0 0 0 1px var(--warning),0 0 40px rgba(245,166,35,.18)}
  .tiles{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  .tile{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .tile .n{font-size:30px;font-weight:700}
  .tile .t{color:var(--muted);font-size:12px;margin-top:2px;letter-spacing:.3px}
  .tile.hit{border-color:var(--warning)}
  .stats{display:flex;gap:22px;flex-wrap:wrap;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .stats div span{display:block}
  .stats .k{color:var(--muted);font-size:12px}
  .stats .v{font-size:20px;font-weight:600;margin-top:2px}
  .feed{background:var(--panel);border:1px solid var(--line);border-radius:16px;display:flex;flex-direction:column;min-height:0}
  .feed h2{font-size:13px;letter-spacing:1.5px;text-transform:uppercase;color:var(--muted);padding:14px 18px;border-bottom:1px solid var(--line)}
  .rows{overflow:hidden;flex:1;display:flex;flex-direction:column}
  .row{display:grid;grid-template-columns:92px 1fr 92px 92px;gap:10px;align-items:center;padding:12px 18px;border-bottom:1px solid var(--line);
       animation:slide .3s ease}
  @keyframes slide{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}
  .row .time{color:var(--muted);font-variant-numeric:tabular-nums;font-size:13px}
  .row .cls{font-weight:600}
  .row .sev{justify-self:start;font-size:12px;font-weight:700;letter-spacing:.5px;padding:3px 8px;border-radius:999px;text-transform:uppercase}
  .sev.info{color:var(--info);background:rgba(56,189,248,.12)}
  .sev.warning{color:var(--warning);background:rgba(245,166,35,.12)}
  .sev.critical{color:var(--critical);background:rgba(239,68,68,.14)}
  .row .lat{color:var(--muted);font-variant-numeric:tabular-nums;font-size:13px;justify-self:end}
  .pill{font-variant-numeric:tabular-nums}
</style></head><body>
<header>
  <div class="dot" id="hdot"></div>
  <h1>SOMEGuard</h1><span class="sub">live SOME/IP intrusion detection</span>
  <span class="live" id="live">connecting…</span>
</header>
<main>
  <div class="left">
    <div class="status" id="status">
      <div class="label">System status</div>
      <div class="big" id="statusBig">MONITORING</div>
      <div class="meta" id="statusMeta">no attacks detected</div>
    </div>
    <div class="tiles" id="tiles"></div>
    <div class="stats">
      <div><span class="k">Alerts</span><span class="v" id="sAlerts">0</span></div>
      <div><span class="k">Inference (mean)</span><span class="v pill" id="sInfer">— ms</span></div>
      <div><span class="k">Last decision</span><span class="v pill" id="sDetect">— ms</span></div>
    </div>
  </div>
  <div class="feed">
    <h2>Alert feed</h2>
    <div class="rows" id="rows"></div>
  </div>
</main>
<script>
const CLASSES=["ErrorOnEvent","ErrorOnError","MissingRequest","MissingResponse"];
const counts={}, infers=[]; CLASSES.forEach(c=>counts[c]=0);
let total=0, lastAttack=0;
const tiles=document.getElementById('tiles');
const tileEl={};
CLASSES.forEach(c=>{const d=document.createElement('div');d.className='tile';
  d.innerHTML=`<div class="n" id="n_${c}">0</div><div class="t">${c.replace(/([A-Z])/g,' $1').trim()}</div>`;
  tiles.appendChild(d);tileEl[c]=d;});
const fmt=t=>new Date(t*1000).toLocaleTimeString('en-GB');
function addRow(a){
  const rows=document.getElementById('rows');
  const r=document.createElement('div');r.className='row';
  r.innerHTML=`<span class="time">${fmt(a.t)}</span><span class="cls">${a.class}</span>`+
    `<span class="sev ${a.severity}">${a.severity}</span>`+
    `<span class="lat">${(a.infer_ms??0).toFixed(1)} ms</span>`;
  rows.insertBefore(r,rows.firstChild);
  while(rows.children.length>14) rows.removeChild(rows.lastChild);
}
function onAlert(a){
  total++; document.getElementById('sAlerts').textContent=total;
  if(a.class in counts){counts[a.class]++;document.getElementById('n_'+a.class).textContent=counts[a.class];
    tileEl[a.class].classList.add('hit');}
  if(typeof a.infer_ms==='number'){infers.push(a.infer_ms);if(infers.length>200)infers.shift();
    document.getElementById('sInfer').textContent=(infers.reduce((x,y)=>x+y,0)/infers.length).toFixed(2)+' ms';}
  if(typeof a.detect_ms==='number')document.getElementById('sDetect').textContent=a.detect_ms.toFixed(1)+' ms';
  addRow(a); lastAttack=Date.now();
  const s=document.getElementById('status');
  const crit=a.severity==='critical';
  s.className='status '+(crit?'attack':'warn');
  document.getElementById('statusBig').textContent=crit?'UNDER ATTACK':'ATTACK DETECTED';
  document.getElementById('statusMeta').textContent=
    `${a.class}  ·  p=${(a.prob??0).toFixed(2)}  ·  ${a.consecutive_windows||1} window(s)  ·  ${a.severity}`;
}
setInterval(()=>{  // decay back to MONITORING after 3 s of quiet
  if(lastAttack && Date.now()-lastAttack>3000){
    const s=document.getElementById('status');s.className='status';
    document.getElementById('statusBig').textContent='MONITORING';
    document.getElementById('statusMeta').textContent='no attacks detected';
    CLASSES.forEach(c=>tileEl[c].classList.remove('hit'));lastAttack=0;}
},500);
fetch('/history').then(r=>r.json()).then(h=>h.slice(-14).forEach(onAlert)).catch(()=>{});
const es=new EventSource('/events');
es.onopen=()=>{document.getElementById('live').textContent='● live';document.getElementById('hdot').style.background='var(--ok)';};
es.onerror=()=>{document.getElementById('live').textContent='reconnecting…';};
es.onmessage=e=>{try{onAlert(JSON.parse(e.data))}catch(_){}};
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/history":
            with STATE["lock"]:
                body = json.dumps(STATE["alerts"][-50:]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            q = queue.Queue(maxsize=200)
            with STATE["lock"]:
                STATE["clients"].add(q)
            try:
                while True:
                    try:
                        a = q.get(timeout=15)
                        self.wfile.write(f"data: {json.dumps(a)}\n\n".encode())
                    except queue.Empty:
                        self.wfile.write(b": keep-alive\n\n")   # comment frame, keeps the socket open
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with STATE["lock"]:
                    STATE["clients"].discard(q)
        else:
            self.send_error(404)


def udp_listener(port, log_path):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    logf = open(log_path, "a", buffering=1)
    print(f"listening for SOMEGuard alerts on UDP {port}")
    while True:
        data, _ = s.recvfrom(65535)
        try:
            a = json.loads(data)
        except ValueError:
            continue
        a.setdefault("t", time.time())
        logf.write(json.dumps(a) + "\n")
        publish(a)


def demo_feeder():
    """Synthetic alerts cycling through the four attacks, for previewing the page without the bench."""
    time.sleep(1)
    print("demo mode: generating synthetic alerts")
    while True:
        for cls in CLASSES:
            sev0 = "info" if cls.startswith("Error") else "warning"
            for w in range(1, random.randint(3, 6)):
                sev = sev0 if w < 3 else ("warning" if sev0 == "info" else "critical")
                publish({"t": time.time(), "class": cls, "prob": round(random.uniform(.85, .99), 2),
                         "severity": sev, "consecutive_windows": w,
                         "infer_ms": round(random.uniform(4.1, 4.5), 2),
                         "detect_ms": round(random.uniform(4.2, 4.7), 2)})
                time.sleep(0.6)
            time.sleep(random.uniform(4, 7))   # quiet gap -> status returns to MONITORING


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5100, help="UDP port SOMEGuard sends alerts to")
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--log", default=os.path.expanduser("~/someguard_logs/alerts_received.jsonl"))
    ap.add_argument("--demo", action="store_true", help="generate synthetic alerts (no bench needed)")
    a = ap.parse_args()

    if a.demo:
        threading.Thread(target=demo_feeder, daemon=True).start()
    else:
        threading.Thread(target=udp_listener, args=(a.port, a.log), daemon=True).start()

    srv = ThreadingHTTPServer(("127.0.0.1", a.http_port), Handler)
    print(f"dashboard at http://localhost:{a.http_port}   (open it and press F11 for full screen)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\ndashboard stopped")


if __name__ == "__main__":
    main()

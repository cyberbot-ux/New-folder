# collector.py
import socketserver, json, time, psutil, os
from datetime import datetime

HOST, PORT = "127.0.0.1", 8765
SCAN_SEC = 1.5
CONN_SAMPLE_EVERY = 4

SAFE_DIR_HINTS = [
    os.path.expandvars(r"%ProgramFiles%"),
    os.path.expandvars(r"%ProgramFiles(x86)%"),
    os.path.expandvars(r"%SystemRoot%"),
]
TEMP_HINTS = [
    os.path.expandvars(r"%TEMP%"),
    os.path.expandvars(r"%TMP%"),
    os.path.expandvars(r"%LOCALAPPDATA%\\Temp"),
    "/tmp",
]
KNOWN_OK_NAMES = {"explorer.exe","cmd.exe","python.exe","chrome.exe","msedge.exe","notepad.exe"}

def in_any_dir(path: str, dirs: list[str]) -> bool:
    p = (path or "").lower()
    for d in dirs:
        if d and p.startswith(d.lower()):
            return True
    return False

def score_process(info: dict):
    score = 0
    exe = (info.get("exe") or "").strip()
    name = (info.get("name") or "").lower()
    reasons = []

    if not exe:
        score += 20; reasons.append("no executable path available")
    else:
        if in_any_dir(exe, TEMP_HINTS):
            score += 20; reasons.append("running from temp directory")
        if not in_any_dir(exe, SAFE_DIR_HINTS):
            score += 8; reasons.append("not in common install directories")

    if name not in KNOWN_OK_NAMES and len(name) >= 12 and any(c.isdigit() for c in name):
        score += 6; reasons.append("name looks random/long")
    if info.get("cpu", 0) > 25:
        score += 6; reasons.append("high cpu usage now")
    if info.get("mem", 0) > 5:
        score += 4; reasons.append("notable memory usage")
    conns = info.get("conns", 0)
    if conns >= 3:
        score += 8; reasons.append("multiple network connections")
    elif conns == 1:
        score += 3; reasons.append("has a network connection")

    try:
        if exe and (time.time() - os.path.getmtime(exe)) < 86400:
            score += 4; reasons.append("recently modified executable")
    except Exception:
        pass

    label = "low" if score < 15 else ("medium" if score < 40 else "high")
    return score, label, reasons

# Prime CPU for accurate instant deltas
for p in psutil.process_iter(['pid']):
    try: p.cpu_percent(None)
    except Exception: pass

def snapshot(tick: int):
    want_conns = (tick % CONN_SAMPLE_EVERY == 0)
    rows = []
    for p in psutil.process_iter(['pid','name','username','exe','status','memory_percent']):
        try:
            with p.oneshot():
                pid = p.info.get('pid')
                name = p.info.get('name') or ''
                user = p.info.get('username') or ''
                exe = p.info.get('exe') or ''
                status = p.info.get('status') or ''
                mem = float(p.info.get('memory_percent') or 0.0)
                cpu = p.cpu_percent(None)
                if want_conns:
                    try:
                        conns = len(p.connections(kind='inet'))
                    except Exception:
                        conns = 0
                else:
                    conns = 0
                score, label, reasons = score_process({"exe":exe,"name":name,"cpu":cpu,"mem":mem,"conns":conns})
                rows.append({
                    "risk": f"{int(score):02d} {label}",
                    "pid": pid, "name": name, "user": user,
                    "cpu": round(cpu,1), "mem": round(mem,2),
                    "conns": conns, "status": status, "exe": exe,
                })
        except Exception:
            continue
    return {
        "stamp": datetime.now().strftime("%H:%M:%S"),
        "tick": tick,
        "fresh_conns": want_conns,
        "rows": rows
    }

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        tick = 0
        # send a tiny hello once (optional)
        self.request.sendall(b'{"hello":"taskwatcher","version":1}\n')
        while True:
            tick += 1
            payload = snapshot(tick)
            line = (json.dumps(payload, separators=(",",":")) + "\n").encode("utf-8")
            try:
                self.request.sendall(line)
            except BrokenPipeError:
                break
            except Exception:
                break
            time.sleep(SCAN_SEC)

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

if __name__ == "__main__":
    with Server((HOST, PORT), Handler) as srv:
        print(f"[collector] serving on {HOST}:{PORT}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass

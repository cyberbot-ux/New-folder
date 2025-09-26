# run_all.py
import subprocess, sys, time, socket, atexit, os, signal

HOST, PORT = "127.0.0.1", 8765
COLLECTOR = os.path.join(os.path.dirname(__file__), "collector.py")
DISPLAY   = os.path.join(os.path.dirname(__file__), "display.py")

procs = []

def _terminate_all():
    for p in procs:
        if p.poll() is None:
            try:
                if os.name == "nt":
                    p.terminate()
                else:
                    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception:
                pass
    # brief grace period
    time.sleep(0.5)
    for p in procs:
        if p.poll() is None:
            try:
                if os.name == "nt":
                    p.kill()
                else:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
            except Exception:
                pass

atexit.register(_terminate_all)

def wait_for_port(host, port, timeout=12.0):
    end = time.time() + timeout
    last_err = None
    while time.time() < end:
        s = socket.socket()
        s.settimeout(1.0)
        try:
            s.connect((host, port))
            s.close()
            return True
        except Exception as e:
            last_err = e
            time.sleep(0.3)
        finally:
            try: s.close()
            except: pass
    return False

def spawn(script_path):
    if os.name == "nt":
        p = subprocess.Popen([sys.executable, script_path], creationflags=0)
    else:
        p = subprocess.Popen([sys.executable, script_path], preexec_fn=os.setsid)
    procs.append(p)
    return p

def main():
    print("[launcher] starting collector...")
    c = spawn(COLLECTOR)

    print("[launcher] waiting for collector to open port", PORT)
    if not wait_for_port(HOST, PORT, timeout=12.0):
        print("[launcher] collector did not open the port in time")
        return

    # small buffer to let first snapshot build
    time.sleep(0.5)

    print("[launcher] starting display...")
    d = spawn(DISPLAY)

    print("[launcher] running. Ctrl+C to quit.")
    # wait on display; if it exits, we exit and clean up
    try:
        d.wait()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()

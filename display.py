# display.py
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import socket, json, threading, queue, time, csv
from datetime import datetime

APP_TITLE = "TaskWatcher Lite — Display (Read‑only)"
HOST, PORT = "127.0.0.1", 8765
REFRESH_MS = 800

class NetReader(threading.Thread):
    def __init__(self, host, port, out_q: queue.Queue):
        super().__init__(daemon=True)
        self.host, self.port, self.out_q = host, port, out_q
        self._stop = threading.Event()

    def stop(self): self._stop.set()

    def run(self):
        backoff = 1.0
        while not self._stop.is_set():
            try:
                with socket.create_connection((self.host, self.port), timeout=5) as s:
                    s_file = s.makefile("r", encoding="utf-8", newline="\n")
                    backoff = 1.0
                    for line in s_file:
                        if self._stop.is_set(): return
                        line = line.strip()
                        if not line: continue
                        try:
                            msg = json.loads(line)
                            if "rows" in msg:
                                self.out_q.put(msg)
                        except json.JSONDecodeError:
                            continue
            except Exception:
                # retry with backoff
                self.out_q.put({"status":"connecting..."})
                time.sleep(backoff)
                backoff = min(5.0, backoff*1.5)

class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("980x560")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        top = ttk.Frame(root, padding=8); top.pack(fill="x")
        ttk.Label(top, text="Filter").pack(side="left")
        self.q = tk.StringVar()
        ent = ttk.Entry(top, textvariable=self.q, width=30); ent.pack(side="left", padx=6)
        ent.bind("<KeyRelease>", self._on_filter_typing)
        ttk.Button(top, text="Export CSV", command=self.export_csv).pack(side="right")

        cols = ("risk","pid","name","user","cpu","mem","conns","status","exe")
        self.tree = ttk.Treeview(root, columns=cols, show="headings")
        for c in cols:
            self.tree.heading(c, text=c.title(), command=lambda c=c: self.sort_by(c, False))
            self.tree.column(c, width=110 if c != "exe" else 420, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=8, pady=6)

        self.status = tk.StringVar(value="connecting to collector…")
        ttk.Label(root, textvariable=self.status, anchor="w").pack(fill="x", padx=8, pady=4)

        self._rows_by_pid = {}
        self._iid_by_pid = {}
        self._filter_after = None

        self._q = queue.Queue()
        self._reader = NetReader(HOST, PORT, self._q); self._reader.start()
        self._after = self.root.after(REFRESH_MS, self._pump)

    def on_close(self):
        if self._after: self.root.after_cancel(self._after)
        if self._reader: self._reader.stop()
        self.root.destroy()

    # networking → UI
    def _pump(self):
        updated = False
        try:
            while True:
                msg = self._q.get_nowait()
                if "rows" in msg:
                    self._rows_by_pid = {r["pid"]: r for r in msg["rows"]}
                    stamp = msg.get("stamp","")
                    net_note = "" if msg.get("fresh_conns") else " (net: cached)"
                    self.status.set(f"updated {stamp} — {len(self._rows_by_pid)} processes{net_note}")
                    updated = True
                elif msg.get("status"):
                    self.status.set(msg["status"])
        except queue.Empty:
            pass
        if updated:
            self.apply_filter_and_diff_draw()
        self._after = self.root.after(REFRESH_MS, self._pump)

    # filter & draw
    def _on_filter_typing(self, _):
        if self._filter_after: self.root.after_cancel(self._filter_after)
        self._filter_after = self.root.after(200, self.apply_filter_and_diff_draw)

    def _passes(self, r, q):
        if not q: return True
        ql = q.lower()
        return ql in str(r["pid"]).lower() or ql in (r["name"] or "").lower() or ql in (r["exe"] or "").lower()

    def apply_filter_and_diff_draw(self):
        q = (self.q.get() or "").strip()
        seen = set()
        for pid, r in self._rows_by_pid.items():
            if not self._passes(r, q): continue
            new_vals = (r['risk'], r['pid'], r['name'], r['user'], f"{r['cpu']:.1f}", f"{r['mem']:.2f}",
                        r['conns'], r['status'], r['exe'])
            if pid in self._iid_by_pid:
                iid = self._iid_by_pid[pid]
                if tuple(self.tree.item(iid, "values")) != tuple(map(str,new_vals)):
                    self.tree.item(iid, values=new_vals)
            else:
                iid = self.tree.insert("", "end", values=new_vals)
                self._iid_by_pid[pid] = iid
            seen.add(pid)
        # remove stale or filtered‑out rows
        for pid, iid in list(self._iid_by_pid.items()):
            if pid not in self._rows_by_pid or pid not in seen:
                try: self.tree.delete(iid)
                except Exception: pass
                self._iid_by_pid.pop(pid, None)

    # sorting
    def sort_by(self, col, descending):
        data = [(self.tree.set(child, col), child) for child in self.tree.get_children('')]
        if col in {"pid","cpu","mem","conns"}:
            def to_num(s):
                try: return float(s)
                except: return -1
            data.sort(key=lambda t: to_num(t[0]), reverse=descending)
        elif col == "risk":
            def risk_key(s):
                try: return int((s or "0").split()[0])
                except: return 0
            data.sort(key=lambda t: risk_key(t[0]), reverse=descending)
        else:
            data.sort(key=lambda t: (t[0] or "").lower(), reverse=descending)
        for i, item in enumerate(data):
            self.tree.move(item[1], '', i)
        self.tree.heading(col, command=lambda: self.sort_by(col, not descending))

    # export
    def export_csv(self):
        fn = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[["CSV","*.csv"]], initialfile="taskwatcher_report.csv")
        if not fn: return
        try:
            with open(fn, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["exported", datetime.now().isoformat()])
                w.writerow(["risk","pid","name","user","cpu","mem","conns","status","exe"])
                for iid in self.tree.get_children():
                    w.writerow(self.tree.item(iid)["values"])
            messagebox.showinfo("Export", f"Saved {fn}")
        except Exception as e:
            messagebox.showerror("Export error", str(e))

if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()

import csv
import json
import queue
import re
import socket
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests

APP_TITLE = "Subdomain Finder - Authorized Domain Audit"
TIMEOUT = 8
MAX_WORKERS = 12
HEADERS = {"User-Agent": "Authorized-Subdomain-Audit/1.0"}

def normalize_domain(value):
    value = value.strip().lower().rstrip(".")
    if value.startswith("http://") or value.startswith("https://"):
        value = urlparse(value).hostname or ""
    value = value.split("/")[0].split(":")[0]
    if not value or len(value) > 253 or "." not in value:
        raise ValueError("একটি সঠিক ডোমেইন দিন, যেমন example.com")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise ValueError("ডোমেইন ফরম্যাট সঠিক নয়।")
    return value

def in_scope(host, root):
    host = host.lower().rstrip(".")
    return host == root or host.endswith("." + root)

def query_crtsh(domain):
    url = "https://crt.sh/"
    response = requests.get(url, params={"q": f"%.{domain}", "output": "json"},
                            headers=HEADERS, timeout=25)
    response.raise_for_status()
    data = response.json()
    found = set()
    for item in data:
        for name in str(item.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if in_scope(name, domain):
                found.add(name)
    return found

def query_hackertarget(domain):
    # Public host-search endpoint; results are treated as untrusted input and scope-checked.
    response = requests.get("https://api.hackertarget.com/hostsearch/",
                            params={"q": domain}, headers=HEADERS, timeout=20)
    response.raise_for_status()
    body = response.text
    if "error" in body.lower()[:100] or "API count exceeded" in body:
        return set()
    found = set()
    for line in body.splitlines():
        host = line.split(",", 1)[0].strip().lower().rstrip(".")
        if in_scope(host, domain):
            found.add(host)
    return found

def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos})
        return ", ".join(ips)
    except socket.gaierror:
        return ""

def check_http(host):
    # Only checks discovered hosts that remain within the entered root domain.
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            response = requests.get(url, headers=HEADERS, timeout=TIMEOUT,
                                    allow_redirects=False, stream=True)
            status = response.status_code
            final_url = response.headers.get("Location", response.url)
            response.close()
            return status, final_url
        except requests.RequestException:
            continue
    return None, ""

class App:
    def __init__(self, root):
        self.root = root
        root.title(APP_TITLE)
        root.geometry("1000x650")
        root.minsize(820, 520)
        self.events = queue.Queue()
        self.rows = []
        self.running = False

        top = ttk.Frame(root, padding=12)
        top.pack(fill="x")
        ttk.Label(top, text="Domain:", font=("Segoe UI", 10, "bold")).pack(side="left")
        self.domain_var = tk.StringVar()
        self.domain_entry = ttk.Entry(top, textvariable=self.domain_var, width=34)
        self.domain_entry.pack(side="left", padx=8)
        self.start_btn = ttk.Button(top, text="Find & Verify", command=self.start_scan)
        self.start_btn.pack(side="left", padx=4)
        self.export_csv_btn = ttk.Button(top, text="Export CSV", command=self.export_csv, state="disabled")
        self.export_csv_btn.pack(side="left", padx=4)
        self.export_txt_btn = ttk.Button(top, text="Export TXT", command=self.export_txt, state="disabled")
        self.export_txt_btn.pack(side="left", padx=4)

        options = ttk.Frame(root, padding=(12, 0, 12, 8))
        options.pack(fill="x")
        self.only404 = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="শুধু HTTP 404 দেখাও", variable=self.only404,
                        command=self.refresh_table).pack(side="left")
        self.status_var = tk.StringVar(value="Ready — শুধুমাত্র নিজের/অনুমোদিত ডোমেইনে ব্যবহার করুন।")
        ttk.Label(options, textvariable=self.status_var).pack(side="right")

        self.progress = ttk.Progressbar(root, mode="determinate", maximum=100)
        self.progress.pack(fill="x", padx=12, pady=(0, 8))

        cols = ("subdomain", "dns", "http", "url")
        self.tree = ttk.Treeview(root, columns=cols, show="headings")
        self.tree.heading("subdomain", text="Subdomain")
        self.tree.heading("dns", text="DNS / IP")
        self.tree.heading("http", text="HTTP Status")
        self.tree.heading("url", text="Final URL")
        self.tree.column("subdomain", width=230)
        self.tree.column("dns", width=180)
        self.tree.column("http", width=100, anchor="center")
        self.tree.column("url", width=400)
        self.tree.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.root.after(100, self.process_events)

    def start_scan(self):
        if self.running:
            return
        try:
            domain = normalize_domain(self.domain_var.get())
        except ValueError as exc:
            messagebox.showerror("Invalid domain", str(exc))
            return
        self.running = True
        self.rows = []
        self.tree.delete(*self.tree.get_children())
        self.progress["value"] = 0
        self.start_btn.config(state="disabled")
        self.export_csv_btn.config(state="disabled")
        self.export_txt_btn.config(state="disabled")
        threading.Thread(target=self.worker, args=(domain,), daemon=True).start()

    def worker(self, domain):
        found = set()
        sources = [("crt.sh", query_crtsh), ("HackerTarget", query_hackertarget)]
        for name, fn in sources:
            self.events.put(("status", f"{name} থেকে খোঁজা হচ্ছে..."))
            try:
                found.update(fn(domain))
            except Exception as exc:
                self.events.put(("log", f"{name}: {exc}"))
        found = sorted(h for h in found if in_scope(h, domain))
        if not found:
            self.events.put(("done", "কোনো সাবডোমেইন পাওয়া যায়নি।"))
            return

        total = len(found)
        self.events.put(("status", f"{total}টি ইউনিক সাবডোমেইন পাওয়া গেছে — DNS/HTTP যাচাই চলছে..."))
        results = []
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {pool.submit(self.verify_one, host): host for host in found}
            completed = 0
            for future in as_completed(futures):
                host = futures[future]
                try:
                    row = future.result()
                except Exception:
                    row = {"subdomain": host, "dns": "", "http": "", "url": ""}
                results.append(row)
                completed += 1
                self.events.put(("progress", int(completed * 100 / total)))
                self.events.put(("row", row))
        self.events.put(("done", f"সম্পন্ন — {len(results)}টি সাবডোমেইন যাচাই হয়েছে।"))

    def verify_one(self, host):
        ip = resolve_host(host)
        if not ip:
            return {"subdomain": host, "dns": "No DNS", "http": "", "url": ""}
        status, final_url = check_http(host)
        return {"subdomain": host, "dns": ip, "http": str(status) if status is not None else "Unreachable",
                "url": final_url}

    def process_events(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "status":
                    self.status_var.set(payload)
                elif kind == "log":
                    self.status_var.set("একটি source ব্যর্থ হয়েছে; অন্য source চালু আছে।")
                elif kind == "progress":
                    self.progress["value"] = payload
                elif kind == "row":
                    self.rows.append(payload)
                    self.add_row(payload)
                elif kind == "done":
                    self.status_var.set(payload)
                    self.running = False
                    self.start_btn.config(state="normal")
                    if self.rows:
                        self.export_csv_btn.config(state="normal")
                        self.export_txt_btn.config(state="normal")
        except queue.Empty:
            pass
        self.root.after(100, self.process_events)

    def add_row(self, row):
        if self.only404.get() and row["http"] != "404":
            return
        self.tree.insert("", "end", values=(row["subdomain"], row["dns"], row["http"], row["url"]))

    def refresh_table(self):
        self.tree.delete(*self.tree.get_children())
        for row in self.rows:
            self.add_row(row)

    def export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                    filetypes=[("CSV files", "*.csv")], initialfile="subdomains.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=["subdomain", "dns", "http", "url"])
            writer.writeheader()
            writer.writerows(self.filtered_rows())
        messagebox.showinfo("Export", "CSV ফাইল সেভ হয়েছে।")

    def export_txt(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                    filetypes=[("Text files", "*.txt")], initialfile="subdomains.txt")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            for row in self.filtered_rows():
                f.write(row["subdomain"] + "\n")
        messagebox.showinfo("Export", "TXT ফাইল সেভ হয়েছে।")

    def filtered_rows(self):
        return [r for r in self.rows if not self.only404.get() or r["http"] == "404"]

if __name__ == "__main__":
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()

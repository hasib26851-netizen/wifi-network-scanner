"""Tkinter GUI and CLI for Wi-Fi Network Scanner (standard library only)."""

from __future__ import annotations

import argparse
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .core import (
    AppState, Device, NetworkInfo, StateStore, compare_scans, demo_devices,
    detect_network, devices_to_csv, devices_to_json, parse_targets,
    ping_host, scan_network,
)

COLORS = {
    "bg": "#0f172a", "panel": "#1e293b", "panel2": "#16213a",
    "text": "#e2e8f0", "muted": "#94a3b8", "accent": "#22d3ee",
    "accent_dark": "#0e7490", "green": "#34d399", "amber": "#fbbf24",
    "red": "#f87171", "border": "#334155",
}

STRINGS = {
    "en": {
        "title": "Wi-Fi Network Scanner",
        "subtitle": "See who is on your own network",
        "scan": "Scan Network", "stop": "Stop", "scanning": "Scanning...",
        "range": "Network range", "search": "Search IP, name, MAC...",
        "filter_all": "All devices", "filter_online": "Online",
        "filter_trusted": "Trusted", "filter_new": "New / unknown",
        "export_csv": "Export CSV", "export_json": "Export JSON",
        "trust": "Mark Trusted", "untrust": "Remove Trusted",
        "copy_ip": "Copy IP", "copy_mac": "Copy MAC",
        "col_status": "Status", "col_ip": "IP Address", "col_host": "Device Name",
        "col_mac": "MAC Address", "col_vendor": "Vendor",
        "col_response": "Response", "col_tags": "Tags",
        "ready": "Ready. Press Scan Network.",
        "safety": "Only scan networks you own or have permission to inspect.",
        "this_pc": "This PC", "router": "Router", "trusted": "Trusted",
        "new": "New", "unknown": "Unknown",
        "devices_found": "{n} device(s) found",
        "new_gone": "{new} new, {gone} gone since last scan",
        "gateway_ping": "Router ping: {ms} ms",
        "no_wifi": "Wi-Fi: not detected",
        "select_first": "Select a device first.",
        "saved": "Saved to {path}",
        "cancelled": "Scan stopped.",
        "last_scan": "Showing last scan from {when}. Press Scan to refresh.",
        "lang_button": "বাংলা",
    },
    "bn": {
        "title": "Wi-Fi নেটওয়ার্ক স্ক্যানার",
        "subtitle": "নিজের নেটওয়ার্কে কে কে আছে দেখুন",
        "scan": "স্ক্যান করুন", "stop": "থামান", "scanning": "স্ক্যান চলছে...",
        "range": "নেটওয়ার্ক রেঞ্জ", "search": "IP, নাম, MAC খুঁজুন...",
        "filter_all": "সব ডিভাইস", "filter_online": "অনলাইন",
        "filter_trusted": "বিশ্বস্ত", "filter_new": "নতুন / অচেনা",
        "export_csv": "CSV এক্সপোর্ট", "export_json": "JSON এক্সপোর্ট",
        "trust": "বিশ্বস্ত করুন", "untrust": "বিশ্বস্ত সরান",
        "copy_ip": "IP কপি", "copy_mac": "MAC কপি",
        "col_status": "অবস্থা", "col_ip": "IP ঠিকানা", "col_host": "ডিভাইসের নাম",
        "col_mac": "MAC ঠিকানা", "col_vendor": "কোম্পানি",
        "col_response": "রেসপন্স", "col_tags": "ট্যাগ",
        "ready": "প্রস্তুত। স্ক্যান করুন বোতামে চাপ দিন।",
        "safety": "শুধু নিজের বা অনুমতি আছে এমন নেটওয়ার্ক স্ক্যান করুন।",
        "this_pc": "এই PC", "router": "রাউটার", "trusted": "বিশ্বস্ত",
        "new": "নতুন", "unknown": "অজানা",
        "devices_found": "{n}টি ডিভাইস পাওয়া গেছে",
        "new_gone": "গত স্ক্যানের পর {new}টি নতুন, {gone}টি নেই",
        "gateway_ping": "রাউটার পিং: {ms} ms",
        "no_wifi": "Wi-Fi: পাওয়া যায়নি",
        "select_first": "আগে একটি ডিভাইস সিলেক্ট করুন।",
        "saved": "সংরক্ষিত: {path}",
        "cancelled": "স্ক্যান থামানো হয়েছে।",
        "last_scan": "{when} এর শেষ স্ক্যান দেখানো হচ্ছে। আবার স্ক্যান করুন।",
        "lang_button": "English",
    },
}


class ScannerApp(tk.Tk):
    def __init__(self, demo: bool = False):
        super().__init__()
        self.demo = demo
        self.store = StateStore()
        self.state: AppState = self.store.load()
        self.lang = self.state.language if self.state.language in STRINGS else "en"
        self.devices: list[Device] = []
        self.network = NetworkInfo()
        self.cancel_event = threading.Event()
        self.events: queue.Queue = queue.Queue()
        self.sort_reverse = False
        self.title(f"Wi-Fi Network Scanner v{__version__}")
        self.geometry("1080x680")
        self.minsize(860, 540)
        self.configure(bg=COLORS["bg"])
        self._set_icon()
        self._build_styles()
        self._build_layout()
        self._apply_language()
        self.after(100, self._poll_events)
        threading.Thread(target=self._load_network, daemon=True).start()
        if demo:
            self._show_devices(demo_devices(), demo=True)
        elif self.state.last_scan:
            self._show_devices(self.state.previous_devices(), restored=True)

    def t(self, key: str, **kwargs) -> str:
        text = STRINGS[self.lang].get(key, STRINGS["en"].get(key, key))
        return text.format(**kwargs) if kwargs else text

    def _set_icon(self) -> None:
        bundle = Path(getattr(sys, "_MEIPASS", ""))
        for candidate in (
            bundle / "assets" / "icon.png",
            Path(__file__).resolve().parents[2] / "assets" / "icon.png",
            Path(sys.executable).resolve().parent / "icon.png",
        ):
            if candidate.exists():
                try:
                    self.iconphoto(True, tk.PhotoImage(file=str(candidate)))
                except tk.TclError:
                    pass
                return

    def _build_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=COLORS["bg"])
        style.configure("Panel.TFrame", background=COLORS["panel"])
        style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"],
                        font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background=COLORS["panel"],
                        foreground=COLORS["text"], font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=COLORS["bg"],
                        foreground=COLORS["muted"], font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=COLORS["bg"],
                        foreground=COLORS["text"], font=("Segoe UI", 20, "bold"))
        style.configure("Accent.TButton", background=COLORS["accent_dark"],
                        foreground="white", font=("Segoe UI", 11, "bold"),
                        padding=(16, 8), borderwidth=0)
        style.map("Accent.TButton", background=[("active", COLORS["accent"]),
                                                ("disabled", COLORS["border"])])
        style.configure("TButton", background=COLORS["panel"],
                        foreground=COLORS["text"], font=("Segoe UI", 10),
                        padding=(10, 6), borderwidth=0)
        style.map("TButton", background=[("active", COLORS["border"])])
        style.configure("TEntry", fieldbackground=COLORS["panel2"],
                        foreground=COLORS["text"], insertcolor=COLORS["text"],
                        borderwidth=1, padding=6)
        style.configure("TCombobox", fieldbackground=COLORS["panel2"],
                        foreground=COLORS["text"], padding=5)
        style.configure("Treeview", background=COLORS["panel2"],
                        fieldbackground=COLORS["panel2"],
                        foreground=COLORS["text"], rowheight=28,
                        font=("Segoe UI", 10), borderwidth=0)
        style.configure("Treeview.Heading", background=COLORS["panel"],
                        foreground=COLORS["accent"],
                        font=("Segoe UI", 10, "bold"), padding=6)
        style.map("Treeview", background=[("selected", COLORS["accent_dark"])])
        style.configure("Horizontal.TProgressbar", background=COLORS["accent"],
                        troughcolor=COLORS["panel"], borderwidth=0)


    def _build_layout(self) -> None:
        root = ttk.Frame(self, padding=16)
        root.pack(fill="both", expand=True)
        header = ttk.Frame(root)
        header.pack(fill="x")
        titles = ttk.Frame(header)
        titles.pack(side="left")
        self.title_label = ttk.Label(titles, style="Title.TLabel")
        self.title_label.pack(anchor="w")
        self.subtitle_label = ttk.Label(titles, style="Muted.TLabel")
        self.subtitle_label.pack(anchor="w")
        self.lang_button = ttk.Button(header, command=self._toggle_language)
        self.lang_button.pack(side="right", anchor="n")

        self.info_label = ttk.Label(root, style="Panel.TLabel", padding=(12, 8))
        self.info_label.pack(fill="x", pady=(12, 10))

        controls = ttk.Frame(root)
        controls.pack(fill="x")
        self.range_label = ttk.Label(controls)
        self.range_label.pack(side="left")
        self.range_var = tk.StringVar()
        ttk.Entry(controls, textvariable=self.range_var, width=22).pack(
            side="left", padx=(6, 10))
        self.scan_button = ttk.Button(controls, style="Accent.TButton",
                                      command=self._start_scan)
        self.scan_button.pack(side="left")
        self.stop_button = ttk.Button(controls, command=self._stop_scan,
                                      state="disabled")
        self.stop_button.pack(side="left", padx=6)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._refresh_table())
        self.search_entry = ttk.Entry(controls, textvariable=self.search_var, width=24)
        self.search_entry.pack(side="right")
        self.filter_var = tk.StringVar()
        self.filter_box = ttk.Combobox(controls, textvariable=self.filter_var,
                                       state="readonly", width=16)
        self.filter_box.pack(side="right", padx=8)
        self.filter_box.bind("<<ComboboxSelected>>", lambda _e: self._refresh_table())

        columns = ("status", "ip", "host", "mac", "vendor", "response", "tags")
        self.tree = ttk.Treeview(root, columns=columns, show="headings",
                                 selectmode="browse")
        widths = {"status": 90, "ip": 130, "host": 190, "mac": 170,
                  "vendor": 190, "response": 95, "tags": 170}
        for col in columns:
            self.tree.column(col, width=widths[col], anchor="w")
            self.tree.heading(col, command=lambda c=col: self._sort_by(c))
        self.tree.tag_configure("new", foreground=COLORS["amber"])
        self.tree.tag_configure("trusted", foreground=COLORS["green"])
        self.tree.tag_configure("self", foreground=COLORS["accent"])
        scrollbar = ttk.Scrollbar(root, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(fill="both", expand=True, pady=(10, 6))
        scrollbar.place(in_=self.tree, relx=1.0, rely=0, relheight=1.0, anchor="ne")
        self.tree.bind("<Button-3>", self._context_menu)
        self.tree.bind("<Double-1>", lambda _e: self._toggle_trusted())

        self.progress = ttk.Progressbar(root, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(2, 6))
        self.status_label = ttk.Label(root, style="Muted.TLabel")
        self.status_label.pack(fill="x")

        footer = ttk.Frame(root)
        footer.pack(fill="x", pady=(8, 0))
        self.trust_button = ttk.Button(footer, command=self._toggle_trusted)
        self.trust_button.pack(side="left")
        self.csv_button = ttk.Button(footer, command=lambda: self._export("csv"))
        self.csv_button.pack(side="left", padx=6)
        self.json_button = ttk.Button(footer, command=lambda: self._export("json"))
        self.json_button.pack(side="left")
        self.safety_label = ttk.Label(footer, style="Muted.TLabel")
        self.safety_label.pack(side="right")


    def _apply_language(self) -> None:
        self.title_label.configure(text=self.t("title"))
        self.subtitle_label.configure(text=self.t("subtitle"))
        self.lang_button.configure(text=self.t("lang_button"))
        self.range_label.configure(text=self.t("range"))
        self.scan_button.configure(text=self.t("scan"))
        self.stop_button.configure(text=self.t("stop"))
        self.trust_button.configure(text=self.t("trust"))
        self.csv_button.configure(text=self.t("export_csv"))
        self.json_button.configure(text=self.t("export_json"))
        self.safety_label.configure(text=self.t("safety"))
        filters = [self.t("filter_all"), self.t("filter_online"),
                   self.t("filter_trusted"), self.t("filter_new")]
        current = self.filter_box.current()
        self.filter_box.configure(values=filters)
        self.filter_box.current(current if current >= 0 else 0)
        headings = {"status": "col_status", "ip": "col_ip", "host": "col_host",
                    "mac": "col_mac", "vendor": "col_vendor",
                    "response": "col_response", "tags": "col_tags"}
        for col, key in headings.items():
            self.tree.heading(col, text=self.t(key))
        if not self.devices:
            self.status_label.configure(text=self.t("ready"))
        self._update_info_label()
        self._refresh_table()

    def _toggle_language(self) -> None:
        self.lang = "bn" if self.lang == "en" else "en"
        self.state.language = self.lang
        self.store.save(self.state)
        self._apply_language()

    def _load_network(self) -> None:
        if self.demo:
            self.network = NetworkInfo(local_ip="192.168.1.5",
                                       cidr="192.168.1.0/24",
                                       gateway="192.168.1.1")
            from .core import WifiInfo
            self.network.wifi = WifiInfo(ssid="HomeWiFi", signal_percent=82,
                                         channel="6")
        else:
            self.network = detect_network()
        self.events.put(("network", self.network))

    def _update_info_label(self) -> None:
        net = self.network
        if not net.local_ip and not self.demo:
            self.info_label.configure(text="...")
            return
        wifi = net.wifi
        if wifi.available:
            wifi_text = f"Wi-Fi: {wifi.ssid}"
            if wifi.signal_percent is not None:
                wifi_text += f"  •  {wifi.signal_percent}%"
            if wifi.channel:
                wifi_text += f"  •  Ch {wifi.channel}"
        else:
            wifi_text = self.t("no_wifi")
        self.info_label.configure(
            text=(f"{self.t('this_pc')}: {net.local_ip or '-'}    "
                  f"{self.t('router')}: {net.gateway or '-'}    {wifi_text}"))


    def _start_scan(self) -> None:
        if self.demo:
            self._show_devices(demo_devices(), demo=True)
            return
        try:
            targets = parse_targets(self.range_var.get())
        except ValueError as exc:
            messagebox.showerror(self.t("title"), str(exc))
            return
        self.cancel_event = threading.Event()
        self.scan_button.configure(state="disabled", text=self.t("scanning"))
        self.stop_button.configure(state="normal")
        self.progress.configure(value=0)
        previous = self.state.previous_devices()
        trusted = list(self.state.trusted.keys())

        def work() -> None:
            devices = scan_network(
                targets, cancel_event=self.cancel_event,
                progress=lambda d, total: self.events.put(("progress", (d, total))),
                self_ip=self.network.local_ip,
                gateway_ip=self.network.gateway,
                trusted_identities=trusted, previous=previous,
            )
            gateway_ms = None
            if self.network.gateway and not self.cancel_event.is_set():
                gateway_ms = ping_host(self.network.gateway, 1000)
            self.events.put(("done", (devices, previous, gateway_ms)))

        threading.Thread(target=work, daemon=True).start()

    def _stop_scan(self) -> None:
        self.cancel_event.set()

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "network":
                    self.network = payload
                    if payload.cidr and not self.range_var.get():
                        self.range_var.set(payload.cidr)
                    self._update_info_label()
                elif kind == "progress":
                    done, total = payload
                    self.progress.configure(value=(done / total * 100) if total else 0)
                    self.status_label.configure(text=f"{self.t('scanning')} {done}/{total}")
                elif kind == "done":
                    self._scan_finished(*payload)
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _scan_finished(self, devices, previous, gateway_ms) -> None:
        self.scan_button.configure(state="normal", text=self.t("scan"))
        self.stop_button.configure(state="disabled")
        self.progress.configure(value=100)
        if self.cancel_event.is_set():
            self.status_label.configure(text=self.t("cancelled"))
            return
        from datetime import datetime
        self.state.last_scan = [d.to_dict() for d in devices]
        self.state.last_scan_at = datetime.now().isoformat(timespec="seconds")
        self.store.save(self.state)
        self._show_devices(devices)
        new, gone = compare_scans(previous, devices)
        message = self.t("devices_found", n=len(devices))
        if previous:
            message += "  •  " + self.t("new_gone", new=len(new), gone=len(gone))
        if gateway_ms is not None:
            message += "  •  " + self.t("gateway_ping", ms=f"{gateway_ms:.0f}")
        self.status_label.configure(text=message)


    def _show_devices(self, devices, demo=False, restored=False) -> None:
        self.devices = devices
        self._refresh_table()
        if demo:
            self.status_label.configure(
                text=self.t("devices_found", n=len(devices)) + "  (demo)")
        elif restored:
            self.status_label.configure(
                text=self.t("last_scan", when=self.state.last_scan_at or "-"))

    def _localized_tags(self, device: Device) -> str:
        labels = {"This PC": self.t("this_pc"), "Router": self.t("router"),
                  "Trusted": self.t("trusted"), "New": self.t("new")}
        return ", ".join(labels.get(tag, tag) for tag in device.tags)

    def _visible_devices(self) -> list[Device]:
        query = self.search_var.get().strip().lower()
        mode = self.filter_box.current()
        visible = []
        for device in self.devices:
            if mode == 1 and device.status != "Online":
                continue
            if mode == 2 and not device.trusted:
                continue
            if mode == 3 and not (device.is_new or not device.trusted):
                continue
            haystack = " ".join([device.ip, device.mac, device.hostname,
                                 device.vendor]).lower()
            if query and query not in haystack:
                continue
            visible.append(device)
        return visible

    def _refresh_table(self) -> None:
        if not hasattr(self, "tree"):
            return
        for item in self.tree.get_children():
            self.tree.delete(item)
        for device in self._visible_devices():
            response = f"{device.response_ms:.0f} ms" if device.response_ms is not None else "-"
            tags = []
            if device.is_new and not device.trusted:
                tags.append("new")
            elif device.trusted:
                tags.append("trusted")
            if device.is_self:
                tags.append("self")
            self.tree.insert("", "end", iid=device.ip, tags=tags, values=(
                device.status, device.ip, device.hostname or "-",
                device.mac or "-", device.vendor or self.t("unknown"),
                response, self._localized_tags(device),
            ))

    def _sort_by(self, column: str) -> None:
        key_funcs = {
            "status": lambda d: d.status,
            "ip": lambda d: tuple(int(p) for p in d.ip.split(".")),
            "host": lambda d: d.hostname.lower(),
            "mac": lambda d: d.mac,
            "vendor": lambda d: d.vendor.lower(),
            "response": lambda d: d.response_ms if d.response_ms is not None else 1e9,
            "tags": lambda d: ", ".join(d.tags),
        }
        self.sort_reverse = not self.sort_reverse
        self.devices.sort(key=key_funcs[column], reverse=self.sort_reverse)
        self._refresh_table()


    def _selected_device(self) -> Device | None:
        selection = self.tree.selection()
        if not selection:
            return None
        return next((d for d in self.devices if d.ip == selection[0]), None)

    def _toggle_trusted(self) -> None:
        device = self._selected_device()
        if device is None:
            messagebox.showinfo(self.t("title"), self.t("select_first"))
            return
        device.trusted = not device.trusted
        if device.trusted:
            device.is_new = False
            self.state.trusted[device.identity] = {
                "name": device.hostname, "ip": device.ip}
        else:
            self.state.trusted.pop(device.identity, None)
        self.store.save(self.state)
        self._refresh_table()
        self.tree.selection_set(device.ip)

    def _copy(self, text: str) -> None:
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)

    def _context_menu(self, event) -> None:
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
        device = self._selected_device()
        if device is None:
            return
        menu = tk.Menu(self, tearoff=0, bg=COLORS["panel"],
                       fg=COLORS["text"], activebackground=COLORS["accent_dark"])
        menu.add_command(label=self.t("copy_ip"),
                         command=lambda: self._copy(device.ip))
        menu.add_command(label=self.t("copy_mac"),
                         command=lambda: self._copy(device.mac))
        menu.add_separator()
        menu.add_command(
            label=self.t("untrust") if device.trusted else self.t("trust"),
            command=self._toggle_trusted)
        menu.tk_popup(event.x_root, event.y_root)

    def _export(self, kind: str) -> None:
        if not self.devices:
            messagebox.showinfo(self.t("title"), self.t("select_first"))
            return
        path = filedialog.asksaveasfilename(
            defaultextension=f".{kind}",
            filetypes=[(kind.upper(), f"*.{kind}")],
            initialfile=f"wifi-scan.{kind}")
        if not path:
            return
        content = (devices_to_csv(self.devices) if kind == "csv"
                   else devices_to_json(self.devices, self.range_var.get()))
        Path(path).write_text(content, encoding="utf-8")
        self.status_label.configure(text=self.t("saved", path=path))


def _print_table(devices: list[Device]) -> None:
    print(f"{'IP':<16} {'MAC':<18} {'Vendor':<24} {'Host':<22} {'ms':>6}  Tags")
    print("-" * 104)
    for d in devices:
        ms = f"{d.response_ms:.0f}" if d.response_ms is not None else "-"
        print(f"{d.ip:<16} {d.mac or '-':<18} {(d.vendor or '-')[:24]:<24} "
              f"{(d.hostname or '-')[:22]:<22} {ms:>6}  {', '.join(d.tags)}")
    print(f"\n{len(devices)} device(s) found.")


def run_cli(args: argparse.Namespace) -> int:
    store = StateStore()
    state = store.load()
    if args.demo:
        devices = demo_devices()
        network_text = "192.168.1.0/24 (demo)"
    else:
        network = detect_network()
        range_text = args.range or network.cidr
        if not range_text:
            print("Could not detect your network. Use --range 192.168.1.0/24",
                  file=sys.stderr)
            return 2
        try:
            targets = parse_targets(range_text)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Scanning {range_text} ({len(targets)} hosts)... "
              "Only scan networks you own or may inspect.")
        devices = scan_network(
            targets, timeout_ms=args.timeout,
            progress=lambda d, t: print(f"\r{d}/{t}", end="", flush=True),
            self_ip=network.local_ip, gateway_ip=network.gateway,
            trusted_identities=list(state.trusted.keys()),
            previous=state.previous_devices(),
        )
        print()
        network_text = range_text
        from datetime import datetime
        state.last_scan = [d.to_dict() for d in devices]
        state.last_scan_at = datetime.now().isoformat(timespec="seconds")
        store.save(state)
    _print_table(devices)
    if args.export:
        path = Path(args.export)
        content = (devices_to_csv(devices) if path.suffix.lower() == ".csv"
                   else devices_to_json(devices, network_text))
        path.write_text(content, encoding="utf-8")
        print(f"Exported to {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wifi-network-scanner",
        description="See who is on your own Wi-Fi/LAN. "
                    "Only scan networks you own or have permission to inspect.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    parser.add_argument("--cli", action="store_true",
                        help="scan in the terminal instead of opening the GUI")
    parser.add_argument("--range", metavar="CIDR",
                        help="network to scan, e.g. 192.168.1.0/24 or 192.168.1.10-50")
    parser.add_argument("--timeout", type=int, default=700,
                        help="ping timeout per host in ms (default 700)")
    parser.add_argument("--export", metavar="FILE",
                        help="export results to a .csv or .json file (CLI mode)")
    parser.add_argument("--demo", action="store_true",
                        help="show fake demo devices (for testing/screenshots)")
    args = parser.parse_args(argv)
    if args.cli or args.range or args.export:
        return run_cli(args)
    ScannerApp(demo=args.demo).mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

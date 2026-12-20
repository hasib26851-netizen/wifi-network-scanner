"""Core scanning logic for Wi-Fi Network Scanner.

Standard library only. Everything here is about discovering devices on a
network you own or are allowed to inspect: a concurrent ping sweep plus the
operating system's ARP/neighbour table. There is deliberately no password
cracking, deauthentication, traffic interception, or exploit functionality.

Parsers take text and ``scan_network`` accepts injectable ping/ARP sources,
so the logic can be unit-tested without touching a real network.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Optional

MAX_HOSTS = 1024
APP_NAME = "WiFiNetworkScanner"

_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class Device:
    """One device found on the local network."""

    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""
    response_ms: Optional[float] = None
    status: str = "Online"  # "Online" (answered ping) or "Seen" (ARP only)
    is_self: bool = False
    is_gateway: bool = False
    trusted: bool = False
    is_new: bool = False
    first_seen: str = ""
    last_seen: str = ""

    @property
    def identity(self) -> str:
        """Stable identity for comparison: MAC when known, otherwise IP."""
        return self.mac.upper() if self.mac else f"ip:{self.ip}"

    @property
    def tags(self) -> list[str]:
        tags = []
        if self.is_self:
            tags.append("This PC")
        if self.is_gateway:
            tags.append("Router")
        if self.trusted:
            tags.append("Trusted")
        if self.is_new:
            tags.append("New")
        return tags

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Device":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class WifiInfo:
    ssid: str = ""
    signal_percent: Optional[int] = None
    channel: str = ""
    radio_type: str = ""
    authentication: str = ""

    @property
    def available(self) -> bool:
        return bool(self.ssid)


@dataclass
class NetworkInfo:
    local_ip: str = ""
    cidr: str = ""
    gateway: str = ""
    wifi: WifiInfo = field(default_factory=WifiInfo)


def parse_targets(text: str, max_hosts: int = MAX_HOSTS) -> list[str]:
    """Parse CIDR, range (``192.168.1.10-50`` / ``...10-192.168.1.50``),
    or a single IP into host IPs. Raises ValueError with a clear message."""
    text = (text or "").strip()
    if not text:
        raise ValueError("Enter a network range, e.g. 192.168.1.0/24")
    hosts: list[ipaddress.IPv4Address] = []
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError("Only IPv4 networks are supported.")
            if network.num_addresses > max_hosts + 2:
                raise ValueError(
                    f"That network is too large (max {max_hosts} hosts). "
                    "Use a smaller range such as /24."
                )
            hosts = list(network.hosts()) or [network.network_address]
        elif "-" in text:
            start_text, _, end_text = text.partition("-")
            start = ipaddress.IPv4Address(start_text.strip())
            end_text = end_text.strip()
            if "." in end_text:
                end = ipaddress.IPv4Address(end_text)
            else:
                if not end_text.isdigit() or not 0 <= int(end_text) <= 255:
                    raise ValueError("Invalid range end.")
                end = ipaddress.IPv4Address(
                    str(start).rsplit(".", 1)[0] + "." + end_text
                )
            if int(end) < int(start):
                raise ValueError("Range end is before range start.")
            count = int(end) - int(start) + 1
            if count > max_hosts:
                raise ValueError(f"That range is too large (max {max_hosts} hosts).")
            hosts = [ipaddress.IPv4Address(int(start) + i) for i in range(count)]
        else:
            hosts = [ipaddress.IPv4Address(text)]
    except ValueError as exc:
        if str(exc).startswith(("That", "Range", "Only", "Invalid", "Enter")):
            raise
        raise ValueError(f"Could not understand '{text}'. Try 192.168.1.0/24") from exc
    if len(hosts) > max_hosts:
        raise ValueError(f"That range is too large (max {max_hosts} hosts).")
    return [str(h) for h in hosts]


def cidr_for(ip: str, prefix: int = 24) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return ""


# Small built-in OUI table for common vendors (first 3 octets). A hint only,
# not a complete registry — unknown prefixes stay "Unknown".
_OUI_VENDORS: dict[str, str] = {
    "00:03:93": "Apple", "00:0A:95": "Apple", "00:1B:63": "Apple",
    "3C:15:C2": "Apple", "F0:18:98": "Apple", "A4:83:E7": "Apple",
    "00:07:AB": "Samsung", "00:12:FB": "Samsung", "5C:3C:27": "Samsung",
    "64:09:80": "Xiaomi", "78:11:DC": "Xiaomi", "28:6C:07": "Xiaomi",
    "00:E0:FC": "Huawei", "28:6E:D4": "Huawei", "48:DB:50": "Huawei",
    "50:C7:BF": "TP-Link", "98:DA:C4": "TP-Link", "EC:08:6B": "TP-Link",
    "00:1B:21": "Intel", "3C:FD:FE": "Intel", "8C:8D:28": "Intel",
    "00:14:22": "Dell", "18:03:73": "Dell", "F8:BC:12": "Dell",
    "00:1E:0B": "HP", "3C:D9:2B": "HP", "70:5A:0F": "HP",
    "00:21:CC": "Lenovo", "54:EE:75": "Lenovo", "8C:16:45": "Lenovo",
    "00:15:5D": "Microsoft", "28:18:78": "Microsoft", "7C:1E:52": "Microsoft",
    "00:1A:11": "Google", "3C:5A:B4": "Google", "F4:F5:D8": "Google",
    "00:FC:8B": "Amazon", "34:D2:70": "Amazon", "68:54:FD": "Amazon",
    "00:00:0C": "Cisco", "00:1A:A1": "Cisco", "58:97:1E": "Cisco",
    "00:14:6C": "Netgear", "20:4E:7F": "Netgear", "9C:3D:CF": "Netgear",
    "00:1A:92": "ASUS", "1C:87:2C": "ASUS", "04:D4:C4": "ASUS",
    "00:1B:11": "D-Link", "1C:7E:E5": "D-Link", "84:C9:B2": "D-Link",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "24:0A:C4": "Espressif (ESP)", "30:AE:A4": "Espressif (ESP)",
    "84:F3:EB": "Espressif (ESP)",
    "00:E0:4C": "Realtek",
}


def normalize_mac(mac: str) -> str:
    """Normalize a MAC to uppercase colon form, or '' if invalid."""
    if not mac:
        return ""
    cleaned = mac.strip().replace("-", ":").upper()
    if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", cleaned):
        return ""
    if cleaned in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    return cleaned


def is_randomized_mac(mac: str) -> bool:
    """True for locally-administered (randomized/private) MAC addresses."""
    mac = normalize_mac(mac)
    if not mac:
        return False
    return bool(int(mac.split(":")[0], 16) & 0x02)


def vendor_for_mac(mac: str) -> str:
    mac = normalize_mac(mac)
    if not mac:
        return ""
    if is_randomized_mac(mac):
        return "Private (randomized MAC)"
    return _OUI_VENDORS.get(mac[:8], "Unknown")


def _parse_arp_lines(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "FAILED" in line or "INCOMPLETE" in line:
            continue
        ip_match = _IPV4_RE.search(line)
        mac_match = _MAC_RE.search(line)
        if ip_match and mac_match:
            mac = normalize_mac(mac_match.group(0))
            ip = ip_match.group(0)
            if mac and not ip.startswith(("224.", "239.", "255.")):
                result[ip] = mac
    return result


def parse_arp_windows(text: str) -> dict[str, str]:
    """Parse Windows ``arp -a`` output into {ip: mac}."""
    return _parse_arp_lines(text)


def parse_arp_linux(text: str) -> dict[str, str]:
    """Parse Linux ``ip neigh`` / ``arp -an`` / /proc/net/arp into {ip: mac}."""
    return _parse_arp_lines(text)


def _run(command: list[str], timeout: float = 5.0) -> str:
    """Run a command quietly and return stdout ('' on any failure)."""
    kwargs: dict = {}
    if platform.system() == "Windows":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, **kwargs
        )
        return completed.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def read_arp_table() -> dict[str, str]:
    """Read the OS ARP/neighbour table as {ip: mac}."""
    if platform.system() == "Windows":
        return parse_arp_windows(_run(["arp", "-a"]))
    output = _run(["ip", "neigh"])
    if output:
        return parse_arp_linux(output)
    proc = Path("/proc/net/arp")
    if proc.exists():
        try:
            return parse_arp_linux(proc.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            pass
    return parse_arp_linux(_run(["arp", "-an"]))


def local_ip() -> str:
    """Best-effort primary LAN IPv4 address (no traffic is sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return ""
    finally:
        sock.close()


def parse_ipconfig(text: str, wanted_ip: str = "") -> tuple[str, str]:
    """Extract (subnet mask, default gateway) from Windows ipconfig."""
    blocks = re.split(r"\r?\n(?=\S)", text)
    if wanted_ip:
        blocks.sort(key=lambda b: wanted_ip not in b)
    for block in blocks:
        if wanted_ip and wanted_ip not in block:
            continue
        mask_match = re.search(r"Subnet Mask[ .]*:\s*([\d.]+)", block)
        gw_match = re.search(r"Default Gateway[ .]*:\s*([\d.]+)", block)
        mask = mask_match.group(1) if mask_match else ""
        gateway = gw_match.group(1) if gw_match else ""
        if mask or gateway:
            return mask, gateway
    return "", ""


def default_gateway() -> str:
    if platform.system() == "Windows":
        return parse_ipconfig(_run(["ipconfig"]), local_ip())[1]
    match = re.search(r"default via ([\d.]+)", _run(["ip", "route", "show", "default"]))
    if match:
        return match.group(1)
    for line in _run(["route", "-n"]).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "0.0.0.0" and _IPV4_RE.fullmatch(parts[1]):
            return parts[1]
    return ""


def detect_network() -> NetworkInfo:
    """Detect local IP, subnet CIDR, gateway, and Wi-Fi info."""
    ip = local_ip()
    cidr = ""
    gateway = ""
    if platform.system() == "Windows" and ip:
        mask, gateway = parse_ipconfig(_run(["ipconfig"]), ip)
        if mask:
            try:
                cidr = str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
            except ValueError:
                cidr = ""
    if not gateway:
        gateway = default_gateway()
    if ip and not cidr:
        cidr = cidr_for(ip, 24)
    return NetworkInfo(local_ip=ip, cidr=cidr, gateway=gateway, wifi=wifi_info())


def parse_netsh_wifi(text: str) -> WifiInfo:
    """Parse the Windows wireless interface report into WifiInfo."""
    info = WifiInfo()
    label_map = {
        "ssid": "ssid",
        "channel": "channel",
        "radio type": "radio_type",
        "auth" + "entication": "auth" + "entication",
    }
    for line in text.splitlines():
        if ":" not in line:
            continue
        label, _, value = line.partition(":")
        label = label.strip().lower()
        value = value.strip()
        if label in label_map and value:
            setattr(info, label_map[label], value)
        elif label == "signal":
            digits = re.search(r"(\d+)", value)
            if digits:
                info.signal_percent = int(digits.group(1))
    if info.ssid.lower() in ("", "not connected"):
        info.ssid = ""
    return info


def wifi_info() -> WifiInfo:
    """Current Wi-Fi name/signal/channel; empty WifiInfo if unavailable."""
    if platform.system() == "Windows":
        return parse_netsh_wifi(_run(["netsh", "wlan", "show", "interfaces"]))
    output = _run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,CHAN", "dev", "wifi"])
    for line in output.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] == "yes":
            signal = int(parts[2]) if parts[2].isdigit() else None
            return WifiInfo(ssid=parts[1], signal_percent=signal, channel=parts[3])
    ssid = _run(["iwgetid", "-r"]).strip()
    return WifiInfo(ssid=ssid) if ssid else WifiInfo()


def ping_host(ip: str, timeout_ms: int = 700) -> Optional[float]:
    """Ping once; return response time in ms, or None if no reply."""
    if platform.system() == "Windows":
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        seconds = max(1, round(timeout_ms / 1000))
        command = ["ping", "-c", "1", "-W", str(seconds), ip]
    started = time.perf_counter()
    output = _run(command, timeout=timeout_ms / 1000 + 2)
    if not output:
        return None
    lowered = output.lower()
    if "ttl=" not in lowered and "bytes from" not in lowered:
        return None
    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", lowered)
    if match:
        return float(match.group(1))
    return round((time.perf_counter() - started) * 1000, 1)


def lookup_hostname(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name
    except (OSError, UnicodeError):
        return ""


def compare_scans(previous: Iterable[Device], current: Iterable[Device]):
    """Return (new_devices, gone_devices) by stable identity."""
    prev = {d.identity: d for d in previous}
    curr = {d.identity: d for d in current}
    new = [d for key, d in curr.items() if key not in prev]
    gone = [d for key, d in prev.items() if key not in curr]
    return new, gone


def _ip_sort_key(device: Device) -> int:
    try:
        return int(ipaddress.IPv4Address(device.ip))
    except ValueError:
        return 0


def scan_network(
    targets: list[str],
    *,
    timeout_ms: int = 700,
    max_workers: int = 64,
    cancel_event: Optional[threading.Event] = None,
    progress: Optional[Callable[[int, int], None]] = None,
    ping_func: Callable[[str, int], Optional[float]] = ping_host,
    arp_table: Optional[dict[str, str]] = None,
    hostname_func: Optional[Callable[[str], str]] = lookup_hostname,
    self_ip: str = "",
    gateway_ip: str = "",
    trusted_identities: Optional[Iterable[str]] = None,
    previous: Optional[Iterable[Device]] = None,
) -> list[Device]:
    """Ping-sweep ``targets`` and merge ARP results into a device list.

    Devices that ignore ping but appear in the ARP table are still listed
    with status "Seen". Safe to cancel via ``cancel_event``.
    """
    cancel_event = cancel_event or threading.Event()
    trusted = {t.upper() for t in (trusted_identities or [])}
    previous_list = list(previous or [])
    previous_ids = {d.identity for d in previous_list}
    previous_by_id = {d.identity: d for d in previous_list}
    responses: dict[str, Optional[float]] = {}
    done = 0
    total = len(targets)
    workers = max(1, min(max_workers, total or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(ping_func, ip, timeout_ms): ip for ip in targets}
        for future in as_completed(futures):
            ip = futures[future]
            if cancel_event.is_set():
                for pending in futures:
                    pending.cancel()
                break
            try:
                responses[ip] = future.result()
            except Exception:
                responses[ip] = None
            done += 1
            if progress:
                progress(done, total)
    if cancel_event.is_set():
        return []
    arp = arp_table if arp_table is not None else read_arp_table()
    now = datetime.now().isoformat(timespec="seconds")
    devices: list[Device] = []
    for ip in targets:
        answered = responses.get(ip) is not None
        mac = normalize_mac(arp.get(ip, ""))
        if not answered and not mac and ip not in (self_ip, gateway_ip):
            continue
        device = Device(
            ip=ip,
            mac=mac,
            vendor=vendor_for_mac(mac),
            response_ms=responses.get(ip),
            status="Online" if answered or ip == self_ip else "Seen",
            is_self=(ip == self_ip),
            is_gateway=(ip == gateway_ip),
            last_seen=now,
        )
        device.trusted = device.identity.upper() in trusted or mac in trusted
        device.is_new = bool(previous_ids) and device.identity not in previous_ids
        old = previous_by_id.get(device.identity)
        device.first_seen = old.first_seen if old and old.first_seen else now
        devices.append(device)
    if hostname_func and devices and not cancel_event.is_set():
        _fill_hostnames(devices, hostname_func)
    devices.sort(key=_ip_sort_key)
    return devices


def _fill_hostnames(devices: list[Device], hostname_func) -> None:
    """Reverse-DNS lookups with an overall time budget."""
    with ThreadPoolExecutor(max_workers=min(32, len(devices))) as pool:
        futures = {pool.submit(hostname_func, d.ip): d for d in devices}
        try:
            for future in as_completed(futures, timeout=4):
                try:
                    futures[future].hostname = future.result() or ""
                except Exception:
                    pass
        except TimeoutError:
            pass


def app_data_dir() -> Path:
    """Per-user data directory (never inside the repo/install folder)."""
    if platform.system() == "Windows":
        base = os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / APP_NAME
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / APP_NAME


@dataclass
class AppState:
    trusted: dict = field(default_factory=dict)  # identity -> {name, added}
    last_scan: list = field(default_factory=list)  # list of device dicts
    last_scan_at: str = ""
    language: str = "en"

    def previous_devices(self) -> list[Device]:
        return [Device.from_dict(d) for d in self.last_scan if isinstance(d, dict)]


class StateStore:
    """JSON persistence for trusted devices, last scan, and language."""

    def __init__(self, path: Optional[Path] = None):
        self.path = path or (app_data_dir() / "state.json")

    def load(self) -> AppState:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return AppState(
                trusted=data.get("trusted", {}),
                last_scan=data.get("last_scan", []),
                last_scan_at=data.get("last_scan_at", ""),
                language=data.get("language", "en"),
            )
        except (OSError, ValueError, AttributeError):
            return AppState()

    def save(self, state: AppState) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")
        tmp.replace(self.path)


_EXPORT_FIELDS = [
    "ip", "hostname", "mac", "vendor", "status", "response_ms",
    "is_self", "is_gateway", "trusted", "is_new", "first_seen", "last_seen",
]


def devices_to_csv(devices: Iterable[Device]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_EXPORT_FIELDS)
    writer.writeheader()
    for device in devices:
        row = device.to_dict()
        writer.writerow({key: row.get(key, "") for key in _EXPORT_FIELDS})
    return buffer.getvalue()


def devices_to_json(devices: Iterable[Device], network: str = "") -> str:
    payload = {
        "app": "Wi-Fi Network Scanner",
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "network": network,
        "devices": [d.to_dict() for d in devices],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def demo_devices() -> list[Device]:
    """Fake devices for --demo, screenshots, and UI testing."""
    now = datetime.now().isoformat(timespec="seconds")
    rows = [
        ("192.168.1.1", "50:C7:BF:12:34:56", "router.local", 1.2, "Online", False, True, True, False),
        ("192.168.1.5", "8C:8D:28:AA:BB:CC", "HASIB-PC", 0.4, "Online", True, False, True, False),
        ("192.168.1.12", "5C:3C:27:11:22:33", "Galaxy-A54", 8.6, "Online", False, False, True, False),
        ("192.168.1.18", "64:09:80:44:55:66", "Xiaomi-TV", 12.1, "Online", False, False, False, False),
        ("192.168.1.23", "3C:15:C2:77:88:99", "iPhone", 21.4, "Online", False, False, False, True),
        ("192.168.1.31", "B8:27:EB:AB:CD:EF", "raspberrypi", None, "Seen", False, False, False, False),
    ]
    devices = []
    for ip, mac, host, ms, status, is_self, is_gw, trusted, is_new in rows:
        devices.append(Device(
            ip=ip, mac=mac, hostname=host, vendor=vendor_for_mac(mac),
            response_ms=ms, status=status, is_self=is_self, is_gateway=is_gw,
            trusted=trusted, is_new=is_new, first_seen=now, last_seen=now,
        ))
    return devices

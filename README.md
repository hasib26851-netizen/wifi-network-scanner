<div align="center">

<img src="assets/icon.png" alt="Wi-Fi Network Scanner icon" width="110">

# Wi-Fi Network Scanner

**See who is on your own network — in one click.**

A free, portable Windows tool that lists every device connected to your
Wi-Fi/LAN, flags new or unknown devices, and remembers the ones you trust.
No install, no account, no data leaves your PC.

[![CI](https://github.com/hasib26851-netizen/wifi-network-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/hasib26851-netizen/wifi-network-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Platform-Windows-blue)
![Python](https://img.shields.io/badge/Python-3.12%2B-yellow)

</div>

![Wi-Fi Network Scanner interface](docs/screenshot.png)

## Features

- **One-click scan** of your Wi-Fi/LAN with auto-detected local IP, subnet,
  and router/gateway — or type a custom range (`192.168.1.0/24`,
  `192.168.1.10-50`).
- **Full device list:** IP, MAC address, hostname, vendor/company,
  response time, and online status.
- **This PC** and **Router** are marked automatically.
- **Unknown-device alerts:** new devices since your last scan are highlighted;
  mark your own devices **Trusted** and they are remembered between runs.
- **Scan comparison:** see how many devices are new and how many disappeared.
- **Wi-Fi info:** current SSID, signal strength, and channel, plus router
  ping/latency after each scan.
- **Modern dark GUI** with progress bar, stop button, search, filters
  (All / Online / Trusted / New), click-to-sort columns, and right-click
  copy IP/MAC.
- **Export** results to CSV or JSON reports.
- **বাংলা / English** interface toggle.
- **Portable:** a single `.exe`, no installation and no Python required.
- **Private by design:** no account, no telemetry, nothing is uploaded.
  Trusted devices and the last scan are stored only on your PC
  (`%APPDATA%\WiFiNetworkScanner`).

## Download

Grab `WiFiNetworkScanner.exe` from the
[latest release](https://github.com/hasib26851-netizen/wifi-network-scanner/releases/latest)
and run it. That's it.

> Windows SmartScreen may warn about an unsigned app the first time —
> choose **More info → Run anyway** if you downloaded it from this repo.

## How to use

1. Connect to the Wi-Fi network you want to check.
2. Open the app — your network range is filled in automatically.
3. Press **Scan Network**.
4. Review the list. Anything highlighted **New** that you don't recognize
   deserves a closer look.
5. Select your own devices and press **Mark Trusted** so future scans only
   flag genuinely new devices.

## Run from source

Requires Python 3.10+ (standard library only — nothing to install):

```bash
git clone https://github.com/hasib26851-netizen/wifi-network-scanner.git
cd wifi-network-scanner
python main.py            # GUI
python main.py --cli      # terminal scan of your detected network
python main.py --cli --range 192.168.1.0/24 --export report.csv
python main.py --demo     # GUI with fake demo devices
```

## Build the Windows .exe yourself

```bash
pip install -r requirements-dev.txt
pyinstaller --onefile --windowed --name WiFiNetworkScanner --icon assets/icon.ico --add-data "assets/icon.png;assets" main.py
```

The executable appears in `dist/`. Releases are also built automatically by
GitHub Actions whenever a `v*` tag is pushed.

## How it works

1. Detects your local IP, subnet, gateway, and Wi-Fi details
   (`ipconfig` / `netsh` on Windows).
2. Sends one ICMP ping to each address in the range, concurrently, with a
   short timeout — a /24 network typically scans in a few seconds.
3. Merges in the operating system's ARP table, so devices that ignore ping
   still show up as **Seen**.
4. Looks up hostnames (reverse DNS) and matches MAC prefixes against a small
   built-in vendor table. Randomized/private MAC addresses are labelled as
   such instead of showing a wrong vendor.
5. Compares device identities (MAC first, IP as fallback) with the previous
   scan and your trusted list.

## Limitations

- Some devices (especially sleeping phones) may not answer ping and may be
  missing from the ARP table, so they can be missed until they wake up.
- Vendor names come from a small built-in table; unknown prefixes show as
  **Unknown**, and phones using randomized MAC addresses can't be identified
  by vendor.
- IPv4 only in v1. Scan size is capped at 1024 hosts per scan.

## Safety & legal use

This tool is for checking **your own network** (or one you have explicit
permission to inspect) — for example, to spot an unfamiliar device at home.
It intentionally has **no** password-cracking, deauthentication/kick,
traffic-interception, or exploit features. Scanning networks you don't own
or aren't authorized to test may be illegal where you live.

## Roadmap

- Background monitoring with a notification when a new device joins
- Device history charts (first/last seen over time)
- Optional open-port check for your own devices
- IPv6 neighbour discovery

## বাংলা

**Wi-Fi নেটওয়ার্ক স্ক্যানার** দিয়ে এক ক্লিকে দেখতে পারবেন আপনার নিজের
Wi-Fi-তে কোন কোন ডিভাইস connected আছে। নতুন বা অচেনা ডিভাইস আলাদা করে
দেখানো হয়, আর নিজের ডিভাইসগুলোকে **বিশ্বস্ত (Trusted)** হিসেবে mark করে
রাখা যায়। অ্যাপের ভেতরে বাংলা/English ভাষা বদলানো যায়। কোনো install বা
account লাগে না, আর আপনার তথ্য কোথাও পাঠানো হয় না। শুধু নিজের বা অনুমতি
আছে এমন নেটওয়ার্কেই ব্যবহার করুন।

## Author

Made by **Muhammad Hasib**

- GitHub: [@hasib26851-netizen](https://github.com/hasib26851-netizen)
- TikTok: [@hasib.wals](https://www.tiktok.com/@hasib.wals) — Bengali documentary videos

## License

[MIT](LICENSE) © 2026 Muhammad Hasib

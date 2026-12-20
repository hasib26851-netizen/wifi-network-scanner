import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wifi_scanner.core import (  # noqa: E402
    AppState, Device, StateStore, compare_scans, demo_devices,
    devices_to_csv, devices_to_json, is_randomized_mac, normalize_mac,
    parse_arp_linux, parse_arp_windows, parse_ipconfig, parse_netsh_wifi,
    parse_targets, scan_network, vendor_for_mac,
)

WINDOWS_ARP = """
Interface: 192.168.1.5 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           50-c7-bf-12-34-56     dynamic
  192.168.1.12          5c-3c-27-11-22-33     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
"""

LINUX_NEIGH = """192.168.1.1 dev wlan0 lladdr 50:c7:bf:12:34:56 REACHABLE
192.168.1.12 dev wlan0 lladdr 5c:3c:27:11:22:33 STALE
192.168.1.99 dev wlan0 FAILED
"""


class TestParseTargets(unittest.TestCase):
    def test_cidr(self):
        hosts = parse_targets("192.168.1.0/30")
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2"])

    def test_short_range(self):
        self.assertEqual(parse_targets("192.168.1.10-12"),
                         ["192.168.1.10", "192.168.1.11", "192.168.1.12"])

    def test_full_range_and_single(self):
        self.assertEqual(len(parse_targets("10.0.0.1-10.0.0.3")), 3)
        self.assertEqual(parse_targets("10.0.0.7"), ["10.0.0.7"])

    def test_too_large(self):
        with self.assertRaises(ValueError):
            parse_targets("10.0.0.0/16")
        with self.assertRaises(ValueError):
            parse_targets("10.0.0.1-10.0.9.1")

    def test_invalid(self):
        for bad in ("", "hello", "999.1.1.1", "192.168.1.50-10"):
            with self.assertRaises(ValueError):
                parse_targets(bad)


class TestMacVendor(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_mac("50-c7-bf-12-34-56"), "50:C7:BF:12:34:56")
        self.assertEqual(normalize_mac("not-a-mac"), "")
        self.assertEqual(normalize_mac("ff:ff:ff:ff:ff:ff"), "")

    def test_vendor(self):
        self.assertEqual(vendor_for_mac("50:C7:BF:00:00:01"), "TP-Link")
        self.assertEqual(vendor_for_mac("00:11:22:33:44:55"), "Unknown")

    def test_randomized(self):
        self.assertTrue(is_randomized_mac("02:11:22:33:44:55"))
        self.assertTrue(is_randomized_mac("DA:A1:19:00:00:01"))
        self.assertFalse(is_randomized_mac("50:C7:BF:12:34:56"))
        self.assertEqual(vendor_for_mac("02:11:22:33:44:55"),
                         "Private (randomized MAC)")


class TestParsers(unittest.TestCase):
    def test_windows_arp(self):
        table = parse_arp_windows(WINDOWS_ARP)
        self.assertEqual(table["192.168.1.1"], "50:C7:BF:12:34:56")
        self.assertNotIn("224.0.0.22", table)

    def test_linux_neigh(self):
        table = parse_arp_linux(LINUX_NEIGH)
        self.assertEqual(table["192.168.1.12"], "5C:3C:27:11:22:33")
        self.assertNotIn("192.168.1.99", table)

    def test_ipconfig(self):
        text = ("Wireless LAN adapter Wi-Fi:\r\n"
                "   IPv4 Address. . . : 192.168.1.5\r\n"
                "   Subnet Mask . . . : 255.255.255.0\r\n"
                "   Default Gateway . : 192.168.1.1\r\n")
        mask, gateway = parse_ipconfig(text, "192.168.1.5")
        self.assertEqual((mask, gateway), ("255.255.255.0", "192.168.1.1"))

    def test_netsh_wifi(self):
        text = ("    SSID                   : HomeWiFi\n"
                "    BSSID                  : 50:c7:bf:12:34:56\n"
                "    Signal                 : 82%\n"
                "    Channel                : 6\n")
        info = parse_netsh_wifi(text)
        self.assertEqual(info.ssid, "HomeWiFi")
        self.assertEqual(info.signal_percent, 82)
        self.assertEqual(info.channel, "6")


class TestScanCompareExport(unittest.TestCase):
    def test_scan_with_fakes(self):
        replies = {"192.168.1.1": 1.0, "192.168.1.5": 0.5}
        devices = scan_network(
            ["192.168.1.1", "192.168.1.5", "192.168.1.9"],
            ping_func=lambda ip, _t: replies.get(ip),
            arp_table={"192.168.1.1": "50:C7:BF:12:34:56",
                       "192.168.1.9": "5C:3C:27:11:22:33"},
            hostname_func=lambda ip: "host-" + ip.split(".")[-1],
            self_ip="192.168.1.5", gateway_ip="192.168.1.1",
            trusted_identities=["50:C7:BF:12:34:56"],
            previous=[Device(ip="192.168.1.1", mac="50:C7:BF:12:34:56")],
        )
        by_ip = {d.ip: d for d in devices}
        self.assertEqual(set(by_ip), {"192.168.1.1", "192.168.1.5", "192.168.1.9"})
        self.assertTrue(by_ip["192.168.1.1"].is_gateway)
        self.assertTrue(by_ip["192.168.1.1"].trusted)
        self.assertFalse(by_ip["192.168.1.1"].is_new)
        self.assertTrue(by_ip["192.168.1.5"].is_self)
        self.assertEqual(by_ip["192.168.1.9"].status, "Seen")
        self.assertTrue(by_ip["192.168.1.9"].is_new)
        self.assertEqual(by_ip["192.168.1.9"].vendor, "Samsung")

    def test_compare(self):
        old = [Device(ip="10.0.0.2", mac="AA:BB:CC:00:00:01"),
               Device(ip="10.0.0.3", mac="AA:BB:CC:00:00:02")]
        new = [Device(ip="10.0.0.9", mac="AA:BB:CC:00:00:01"),
               Device(ip="10.0.0.4", mac="AA:BB:CC:00:00:03")]
        added, gone = compare_scans(old, new)
        self.assertEqual([d.ip for d in added], ["10.0.0.4"])
        self.assertEqual([d.ip for d in gone], ["10.0.0.3"])

    def test_export(self):
        devices = demo_devices()
        csv_text = devices_to_csv(devices)
        self.assertIn("192.168.1.1", csv_text)
        self.assertTrue(csv_text.startswith("ip,hostname,mac"))
        json_text = devices_to_json(devices, "192.168.1.0/24")
        self.assertIn('"network": "192.168.1.0/24"', json_text)
        self.assertIn("HASIB-PC", json_text)

    def test_state_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.json")
            state = AppState(trusted={"AA:BB:CC:00:00:01": {"name": "phone"}},
                             last_scan=[demo_devices()[0].to_dict()],
                             language="bn")
            store.save(state)
            loaded = store.load()
            self.assertEqual(loaded.language, "bn")
            self.assertIn("AA:BB:CC:00:00:01", loaded.trusted)
            self.assertEqual(loaded.previous_devices()[0].ip, "192.168.1.1")


if __name__ == "__main__":
    unittest.main()

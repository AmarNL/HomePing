import json
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import main as homeping  # noqa: E402


class TestHomePing(unittest.TestCase):
    def test_parse_mac_and_magic_packet(self) -> None:
        self.assertEqual(homeping.parse_mac("AA:BB:CC:DD:EE:FF"), bytes.fromhex("aabbccddeeff"))
        self.assertEqual(homeping.parse_mac("aa-bb-cc-dd-ee-ff"), bytes.fromhex("aabbccddeeff"))
        self.assertEqual(homeping.parse_mac("AABBCCDDEEFF"), bytes.fromhex("aabbccddeeff"))

        pkt = homeping.build_magic_packet("AA:BB:CC:DD:EE:FF")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:], bytes.fromhex("aabbccddeeff") * 16)

        with self.assertRaises(ValueError):
            homeping.parse_mac("not-a-mac")

    def test_check_tcp_open_and_closed(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            res_up = homeping.check_tcp("127.0.0.1", port, timeout=1.0)
            self.assertTrue(res_up["online"])
            self.assertIsNotNone(res_up["latency_ms"])
            self.assertEqual(res_up["method"], f"tcp:{port}")

        # After closing, connection should fail
        res_down = homeping.check_tcp("127.0.0.1", port, timeout=0.3)
        self.assertFalse(res_down["online"])
        self.assertIsNone(res_down["latency_ms"])

    def test_load_hosts_from_config_and_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "hosts.json"
            cfg.write_text(
                json.dumps(
                    [
                        {
                            "name": "TrueNAS",
                            "host": "192.168.1.50",
                            "port": 443,
                            "mac": "11:22:33:44:55:66",
                            "url": "https://truenas.local",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            hosts = homeping.load_hosts(str(cfg), targets=["127.0.0.1:8080"])
            self.assertEqual(len(hosts), 2)
            self.assertEqual(hosts[0].name, "TrueNAS")
            self.assertEqual(hosts[0].mac, "11:22:33:44:55:66")
            self.assertEqual(hosts[1].port, 8080)

    def test_http_dashboard_serve_endpoints(self) -> None:
        sent_macs: list[str] = []

        def fake_checker(hosts: list[homeping.HostEntry], timeout: float) -> list[dict]:
            return [
                {
                    "name": h.name,
                    "host": h.host,
                    "port": h.port,
                    "mac": h.mac,
                    "url": h.url,
                    "online": True,
                    "latency_ms": 1.23,
                    "method": "tcp:80",
                    "error": None,
                }
                for h in hosts
            ]

        def fake_wol(mac: str) -> bytes:
            pkt = homeping.build_magic_packet(mac)
            sent_macs.append(mac)
            return pkt

        hosts = [homeping.HostEntry(name="LabNAS", host="10.0.0.10", port=80, mac="AA:BB:CC:DD:EE:FF", url="http://nas.local")]
        srv = homeping.create_server("127.0.0.1", 0, hosts, checker=fake_checker, wol_sender=fake_wol)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("LabNAS", body)
                self.assertIn("Wake (WoL)", body)
                self.assertIn('name="viewport"', body)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data[0]["name"], "LabNAS")
                self.assertTrue(data[0]["online"])

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/wol",
                data=json.dumps({"mac": "AA:BB:CC:DD:EE:FF"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                wol_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(wol_res["ok"])
                self.assertEqual(wol_res["bytes"], 102)
            self.assertEqual(sent_macs, ["AA:BB:CC:DD:EE:FF"])

            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/wol",
                data=json.dumps({"mac": "bad"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

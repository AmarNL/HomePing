"""HomePing v0.1.0 — Homelab TCP/ICMP reachability checker, Wake-on-LAN sender & mobile web dashboard."""

from __future__ import annotations

import argparse
import concurrent.futures
import html
import json
import os
import platform
import re
import socket
import subprocess
import time
from dataclasses import dataclass, asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse


VERSION = "0.1.0"
MAC_RE = re.compile(r"^[0-9a-fA-F]{12}$")


@dataclass
class HostEntry:
    name: str
    host: str
    port: int | None = None
    mac: str | None = None
    url: str | None = None


def parse_mac(mac: str) -> bytes:
    """Parse a MAC address in colon, dash, or compact hex format into 6 bytes."""
    cleaned = re.sub(r"[:\-\.\s]", "", mac.strip())
    if not MAC_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return bytes.fromhex(cleaned)


def build_magic_packet(mac: str) -> bytes:
    """Build a 102-byte Wake-on-LAN magic packet (6x 0xFF + 16x MAC)."""
    mac_bytes = parse_mac(mac)
    return b"\xff" * 6 + mac_bytes * 16


def send_wol(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> bytes:
    """Send a Wake-on-LAN magic packet over UDP broadcast and return the packet bytes."""
    packet = build_magic_packet(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, port))
    return packet


def check_tcp(host: str, port: int, timeout: float = 1.5) -> dict[str, Any]:
    """Check TCP reachability of host:port and measure connect latency in ms."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return {"online": True, "latency_ms": elapsed_ms, "method": f"tcp:{port}", "error": None}
    except OSError as exc:
        return {"online": False, "latency_ms": None, "method": f"tcp:{port}", "error": str(exc)}


def check_icmp(host: str, timeout: float = 1.5) -> dict[str, Any]:
    """Check ICMP reachability using the system ping command."""
    is_windows = platform.system().lower() == "windows"
    timeout_ms = max(100, int(timeout * 1000))
    timeout_s = max(1, int(round(timeout)))
    cmd = (
        ["ping", "-n", "1", "-w", str(timeout_ms), host]
        if is_windows
        else ["ping", "-c", "1", "-W", str(timeout_s), host]
    )
    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2.0)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if proc.returncode == 0:
            match = re.search(r"time[=<]\s*([\d.]+)\s*ms", proc.stdout, re.IGNORECASE)
            latency = float(match.group(1)) if match else elapsed_ms
            return {"online": True, "latency_ms": round(latency, 2), "method": "icmp", "error": None}
        return {"online": False, "latency_ms": None, "method": "icmp", "error": "unreachable"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"online": False, "latency_ms": None, "method": "icmp", "error": str(exc)}


def check_host(entry: HostEntry, timeout: float = 1.5) -> dict[str, Any]:
    """Check a HostEntry via TCP (if port specified) or ICMP."""
    result = check_tcp(entry.host, entry.port, timeout=timeout) if entry.port else check_icmp(entry.host, timeout=timeout)
    return {
        **asdict(entry),
        **result,
    }


def check_all(hosts: list[HostEntry], timeout: float = 1.5) -> list[dict[str, Any]]:
    """Check all configured hosts concurrently."""
    if not hosts:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(hosts))) as pool:
        return list(pool.map(lambda h: check_host(h, timeout=timeout), hosts))


def parse_target_spec(spec: str) -> HostEntry:
    """Parse 'host' or 'host:port' into a HostEntry."""
    if ":" in spec and not spec.startswith("["):
        host, port_str = spec.rsplit(":", 1)
        return HostEntry(name=spec, host=host, port=int(port_str))
    return HostEntry(name=spec, host=spec)


def load_hosts(config_path: str | None, targets: list[str] | None = None) -> list[HostEntry]:
    """Load hosts from JSON config and/or CLI target specs, falling back to sensible defaults."""
    entries: list[HostEntry] = []
    if config_path:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
        for item in raw:
            entries.append(
                HostEntry(
                    name=item["name"],
                    host=item["host"],
                    port=item.get("port"),
                    mac=item.get("mac"),
                    url=item.get("url"),
                )
            )
    if targets:
        entries.extend(parse_target_spec(t) for t in targets)
    if not entries:
        entries = [
            HostEntry(name="Localhost", host="127.0.0.1"),
            HostEntry(name="Cloudflare DNS", host="1.1.1.1", port=443, url="https://1.1.1.1"),
        ]
    return entries


def render_dashboard_html(results: list[dict[str, Any]]) -> str:
    """Render a mobile-friendly HTML5 status & Wake-on-LAN dashboard."""
    cards: list[str] = []
    for item in results:
        online = bool(item.get("online"))
        badge_cls = "badge-up" if online else "badge-down"
        badge_txt = "ONLINE" if online else "OFFLINE"
        latency = f"{item['latency_ms']} ms" if item.get("latency_ms") is not None else "—"
        name = html.escape(str(item.get("name", item.get("host", ""))))
        host = html.escape(str(item.get("host", "")))
        method = html.escape(str(item.get("method", "")))
        mac = item.get("mac")
        url = item.get("url")

        actions = []
        if mac:
            safe_mac = html.escape(str(mac), quote=True)
            actions.append(f'<button class="btn-wol" onclick="sendWol(\'{safe_mac}\', this)">Wake (WoL)</button>')
        if url:
            safe_url = html.escape(str(url), quote=True)
            actions.append(f'<a class="btn-link" href="{safe_url}" target="_blank" rel="noopener">Open</a>')

        cards.append(
            f"""<div class="card">
  <div class="card-top">
    <div>
      <div class="host-name">{name}</div>
      <div class="host-sub">{host} · {method}</div>
    </div>
    <span class="badge {badge_cls}">{badge_txt}</span>
  </div>
  <div class="card-meta">Latency: <strong>{latency}</strong></div>
  <div class="card-actions">{"".join(actions)}</div>
</div>"""
        )

    cards_html = "\n".join(cards) if cards else '<p class="empty">No hosts configured.</p>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HomePing v{VERSION}</title>
<style>
  :root {{ color-scheme: dark; --bg: #0f172a; --card: #1e293b; --text: #f8fafc; --muted: #94a3b8; --up: #22c55e; --down: #ef4444; --accent: #38bdf8; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 16px; }}
  header {{ display: flex; justify-content: space-between; align-items: center; max-width: 720px; margin: 0 auto 16px; }}
  h1 {{ font-size: 1.35rem; margin: 0; }}
  .grid {{ display: grid; gap: 12px; max-width: 720px; margin: 0 auto; }}
  .card {{ background: var(--card); border-radius: 14px; padding: 14px 16px; border: 1px solid #334155; }}
  .card-top {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
  .host-name {{ font-weight: 700; font-size: 1.05rem; }}
  .host-sub {{ color: var(--muted); font-size: 0.85rem; margin-top: 2px; }}
  .badge {{ font-size: 0.75rem; font-weight: 700; padding: 4px 10px; border-radius: 999px; }}
  .badge-up {{ background: rgba(34,197,94,.18); color: var(--up); }}
  .badge-down {{ background: rgba(239,68,68,.18); color: var(--down); }}
  .card-meta {{ margin-top: 10px; font-size: 0.9rem; color: var(--muted); }}
  .card-actions {{ margin-top: 12px; display: flex; gap: 8px; flex-wrap: wrap; }}
  button, .btn-link {{ border: 0; border-radius: 10px; padding: 8px 14px; font-size: 0.88rem; font-weight: 600; cursor: pointer; text-decoration: none; }}
  .btn-refresh {{ background: #334155; color: var(--text); }}
  .btn-wol {{ background: var(--accent); color: #082f49; }}
  .btn-link {{ background: #334155; color: var(--text); display: inline-block; }}
</style>
</head>
<body>
<header>
  <h1>HomePing <small style="color:var(--muted);font-weight:400;">v{VERSION}</small></h1>
  <button class="btn-refresh" onclick="location.reload()">Refresh</button>
</header>
<main class="grid">
{cards_html}
</main>
<script>
async function sendWol(mac, btn) {{
  btn.disabled = true;
  btn.textContent = "Sending...";
  try {{
    const res = await fetch("/api/wol", {{
      method: "POST",
      headers: {{"Content-Type": "application/json"}},
      body: JSON.stringify({{mac}})
    }});
    const data = await res.json();
    btn.textContent = data.ok ? "Sent!" : "Error";
  }} catch (e) {{
    btn.textContent = "Failed";
  }}
  setTimeout(() => {{ btn.disabled = false; btn.textContent = "Wake (WoL)"; }}, 2000);
}}
</script>
</body>
</html>
"""


def create_server(
    bind_host: str,
    bind_port: int,
    hosts: list[HostEntry],
    timeout: float = 1.5,
    checker: Callable[[list[HostEntry], float], list[dict[str, Any]]] = check_all,
    wol_sender: Callable[[str], bytes] = send_wol,
) -> ThreadingHTTPServer:
    """Create the HomePing HTTP dashboard server."""

    class HomePingHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/api/status":
                self._send_json(200, checker(hosts, timeout))
                return
            if path == "/":
                results = checker(hosts, timeout)
                body = render_dashboard_html(results).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            if path != "/api/wol":
                self._send_json(404, {"error": "Not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
                mac = str(data.get("mac", "")).strip()
                packet = wol_sender(mac)
                self._send_json(200, {"ok": True, "mac": mac, "bytes": len(packet)})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

    return ThreadingHTTPServer((bind_host, bind_port), HomePingHandler)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="homeping",
        description=f"HomePing v{VERSION} — homelab TCP/ICMP reachability, Wake-on-LAN & web dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"HomePing v{VERSION}")
    parser.add_argument("--serve", action="store_true", help="Start the local mobile-friendly web dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address for --serve (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port for --serve (default: 8080)")
    parser.add_argument("--config", help="Path to JSON hosts config file")
    parser.add_argument("--target", action="append", help="Target host or host:port (repeatable)")
    parser.add_argument("--timeout", type=float, default=1.5, help="Check timeout in seconds (default: 1.5)")
    parser.add_argument("--json", action="store_true", help="Output check results as JSON")

    sub = parser.add_subparsers(dest="command")
    p_check = sub.add_parser("check", help="Check reachability of configured or target hosts")
    p_check.add_argument("--config", help="Path to JSON hosts config file")
    p_check.add_argument("--target", action="append", help="Target host or host:port (repeatable)")
    p_check.add_argument("--timeout", type=float, default=1.5, help="Check timeout in seconds")
    p_check.add_argument("--json", action="store_true", help="Output results as JSON")

    p_wol = sub.add_parser("wol", help="Send a Wake-on-LAN magic packet")
    p_wol.add_argument("mac", help="Target MAC address (e.g. AA:BB:CC:DD:EE:FF)")
    p_wol.add_argument("--broadcast", default="255.255.255.255", help="Broadcast IP (default: 255.255.255.255)")
    p_wol.add_argument("--port", type=int, default=9, help="UDP port (default: 9)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "wol":
        packet = send_wol(args.mac, broadcast=args.broadcast, port=args.port)
        print(f"Sent Wake-on-LAN magic packet ({len(packet)} bytes) to {args.mac} via {args.broadcast}:{args.port}")
        return 0

    hosts = load_hosts(args.config, args.target)

    if args.serve:
        server = create_server(args.host, args.port, hosts, timeout=args.timeout)
        print(f"HomePing v{VERSION} dashboard listening on http://{args.host}:{server.server_address[1]}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down HomePing dashboard.")
        finally:
            server.server_close()
        return 0

    results = check_all(hosts, timeout=args.timeout)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for item in results:
            status = "ONLINE " if item["online"] else "OFFLINE"
            lat = f"{item['latency_ms']} ms" if item["latency_ms"] is not None else "—"
            print(f"[{status}] {item['name']} ({item['host']}) via {item['method']} | latency: {lat}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# HomePing

> **Guide & Preview:** [amarnl.github.io/guides/homeping.html](https://amarnl.github.io/guides/homeping.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 (Working)

Lightweight homelab/NAS reachability checker, Wake-on-LAN magic packet sender, and mobile-friendly local web dashboard built with Python 3.12 stdlib.

## Features (v0.1.0)

- Fast concurrent TCP & ICMP host health checks (`check`)
- Wake-on-LAN 102-byte UDP magic packet sender (`wol`)
- Mobile-friendly dark-mode local web dashboard (`--serve`) with `/api/status` and `/api/wol`
- JSON host config (`--config hosts.json`) with optional bookmark URLs and MAC addresses

## Usage

```bash
# Check targets via CLI
python src/main.py check --target 127.0.0.1:8080 --target 1.1.1.1:443
python src/main.py check --config hosts.json --json

# Send a Wake-on-LAN magic packet
python src/main.py wol AA:BB:CC:DD:EE:FF

# Start the mobile-friendly local web dashboard
python src/main.py --serve --host 0.0.0.0 --port 8080 --config hosts.json
```

Example `hosts.json`:

```json
[
  {
    "name": "TrueNAS",
    "host": "192.168.1.50",
    "port": 443,
    "mac": "AA:BB:CC:DD:EE:FF",
    "url": "https://truenas.local"
  }
]
```

## Testing

```bash
python -m unittest discover -s tests -v
```

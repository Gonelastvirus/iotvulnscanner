# IoT Device Vulnerability Scanner

A Python Flask web application that scans your local network for IoT devices, identifies vulnerabilities using the public NVD/CVE database, and generates security reports.

## Stack

- **Backend**: Python 3.11 + Flask
- **Frontend**: HTML + Bootstrap 5 + Bootstrap Icons
- **Network scanning**: nmap + python-nmap
- **CVE lookup**: NVD REST API (services.nvd.nist.gov)

## Project Structure

```
main.py          — Flask app (routes and scan orchestration)
scanner.py       — Network scanning, CVE lookups, recommendations
templates/
  index.html     — Bootstrap dark-theme UI
static/
  css/style.css  — Custom styles
  js/main.js     — Scan polling and result rendering
pyproject.toml   — Python dependencies
```

## Features

- Network device discovery via nmap ping scan (`-sn`)
- Port scanning (top 100 ports with service/version detection)
- CVE vulnerability lookup from NVD by vendor keyword
- Per-device security recommendations
- Real-time scan progress via polling (`/status`)
- Downloadable Markdown report (`/report`)

## Running

```bash
python main.py
```

Runs on port 5000 (or `$PORT` env var).

## API Endpoints

- `GET /` — Dashboard UI
- `POST /scan` — Start a scan (`{ network_range, scan_ports }`)
- `GET /status` — Poll scan progress
- `GET /results` — Get scan results as JSON
- `GET /report` — Download Markdown report

# NetSentry

![CI](https://github.com/B1ackEx/NetSentry/actions/workflows/ci.yml/badge.svg)

![Python](https://img.shields.io/badge/Python-3.14-3776ab) ![C++](https://img.shields.io/badge/C++-17-00599c) ![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688) ![tests](https://img.shields.io/badge/tests-52_passing-2ea44f) ![platform](https://img.shields.io/badge/platform-Kali_Linux-557c94)

**Network Security Assessment & Vulnerability Intelligence Platform**

NetSentry discovers hosts on a private network, scans their ports, matches
detected service versions against NVD, ranks the results and produces PDF
reports from a web dashboard.

## Features

<img width="800" height="450" alt="netsentry_demo" src="https://github.com/user-attachments/assets/ff2867a2-cc2b-4eb5-ac15-956312cd6c1d" />

- Asset inventory with importance levels and host discovery
- C++ multithreaded TCP connect scanner with rate limits
- Nmap service version detection and NVD CVE lookup
- Findings marked *potential* until verified, with a confirmation note
- Explainable priority scores and scan-to-scan comparison
- Optional AI explanations, with template fallback
- Dashboard with charts and a subnet map, and PDF reports

## Architecture

~~~mermaid
flowchart LR
  UI[Web dashboard] -->|API key| API[FastAPI]
  API --> DB[(SQLite)]
  API --> ENG[C++ scanner]
  API --> NMAP[Nmap]
  ENG --> NET[Private network]
  NMAP --> NET
  API -->|CPE only| NVD[NVD API]
  API -.->|optional, redacted| AI[AI API]
  API --> PDF[PDF report]
~~~

## Screenshots

<p align="center">
  <img src="screenshots/login.png" alt="Sign in" width="80%">
  <br><b>Sign in</b>
</p>

<table>
<tr>
<td width="50%" align="center" valign="top"><img src="screenshots/overview.png" alt="Overview dashboard" width="100%"><br><b>Overview dashboard</b></td>
<td width="50%" align="center" valign="top"><img src="screenshots/findings.png" alt="Findings" width="100%"><br><b>Findings</b></td>
</tr>
<tr>
<td width="50%" align="center" valign="top"><img src="screenshots/report.png" alt="PDF report" width="100%"><br><b>PDF report</b></td>
</tr>
</table>

## Requirements

Developed on Kali Linux with Python 3.14. You need g++, CMake and Nmap:

    sudo apt install -y g++ cmake nmap python3-venv

## Installation

    git clone https://github.com/B1ackEx/NetSentry.git
    cd NetSentry
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r backend/requirements.txt
    cmake -S cpp-engine -B cpp-engine/build
    cmake --build cpp-engine/build
    alembic upgrade head

## Configuration

Create a `.env` file in the project root. Never commit it.

| Setting | Purpose |
|---|---|
| NETSENTRY_API_KEY | Required. Full access |
| NETSENTRY_VIEWER_KEY | Optional. Read-only |
| NETSENTRY_NVD_API_KEY | Optional. Higher NVD rate limit |
| NETSENTRY_AI_API_KEY | Optional. AI text (Groq by default) |

Generate a key:

    python3 -c "import secrets; print(secrets.token_urlsafe(32))"

## Run

    uvicorn app.main:app --app-dir backend

Open http://127.0.0.1:8000 and sign in. API docs are at /docs and in
[docs/API.md](docs/API.md).

## Demo workflow

1. Add an asset you own, or discover a /24.
2. Detect services.
3. Look up CVEs from the Scans page.
4. Review a finding and verify it.
5. Download the PDF report.

## Why findings say "potential"

A version match is not proof. In testing against OpenSSH on Kali:

| Match | Reality, from its description |
|---|---|
| CVE-2026-60002 | Affects the SSH client, not the server |
| CVE-2008-3844 | Concerns tampered Red Hat packages from 2008 |
| CVE-2026-123158 | Needs musl libc without PAM; Kali uses glibc |

## Testing

Build the scan engine first.

    PYTHONPATH=backend python -m pytest backend/tests -q

External services are replaced with fakes in tests.

## Security

See [SECURITY.md](SECURITY.md). Scan only systems you own or have written
permission to assess.

## Known limitations

- Private IPv4 scanning only, at most a /24, TCP only
- No user accounts or TLS; run it on localhost
- NVD gaps and backported fixes cause misses and false positives
- Priority score is a project heuristic
- A scan interrupted by a server restart stays marked running

## Future improvements

scheduled scans, user accounts, IPv6.

---

This product uses data from the NVD API but is not endorsed or certified by
the NVD.

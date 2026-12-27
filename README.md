
# NetSentry

Network Security Assessment & Vulnerability Intelligence Platform.

NetSentry is a Python and C++ based project for organizing
network security assessments. It is being developed as a
modular platform for asset discovery, service enumeration,
vulnerability analysis and security reporting.

## Current Development

Milestone 3 - Advanced Backend (complete)

### Implemented

- FastAPI application
- SQLite database integration
- SQLAlchemy data models
- Network asset registration
- Scan record management
- Security finding management
- CVE identifier validation
- CVSS score validation
- Dashboard summary endpoint
- Automated API tests

### Technology

- Python
- FastAPI
- SQLAlchemy
- SQLite
- Pydantic
- Pytest
- C++ (planned)

## Project Structure

- backend/ - API and database
- cpp-engine/ - C++ network engine
- frontend/ - Web interface
- database/ - Local database
- docs/ - Technical documentation
- screenshots/ - Application screenshots

## Running Locally

Clone the repository and enter its directory.

Create and activate a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install dependencies:

    pip install -r backend/requirements.txt

Create or upgrade the database:

    alembic upgrade head

Start the backend:

    PYTHONPATH=backend uvicorn app.main:app --app-dir backend --reload

Open the API documentation:

    http://127.0.0.1:8000/docs

## Authentication

Set NETSENTRY_API_KEY (full access) and, optionally, NETSENTRY_VIEWER_KEY
(read-only) in a .env file in the project root. Send the key in the
X-API-Key header. Never commit the .env file.

## Scan Engine

Build it before running scans or tests:

    cmake -S cpp-engine -B cpp-engine/build
    cmake --build cpp-engine/build

It performs TCP connect scans of private IPv4 addresses, at most a /24.

## Running Tests

    PYTHONPATH=backend python -m pytest backend/tests -q

## Security Scope

NetSentry is intended for authorized security assessments
and isolated lab environments.

The initial asset registration API accepts private IP
addresses only. Actual scanning functionality will be
implemented in later development milestones.

## Development Status

This project is under active development. Features are
added and tested incrementally.

## Vulnerability Intelligence

Run a scan, then POST /api/v1/scans/{id}/analyze. Nmap detects versions and
the NVD API supplies CVEs. Matches are "potential" until verified: backported
fixes cause false positives and incomplete NVD data causes misses.
Set NETSENTRY_NVD_API_KEY in .env for a higher rate limit (optional).

This product uses data from the NVD API but is not endorsed or certified by
the NVD.

## Risk Analysis and AI Assistant

Priority scores are a transparent project heuristic, not an industry standard.
AI text is optional: set NETSENTRY_AI_API_KEY (Groq by default). IP addresses
and registered hostnames are redacted before a request is sent. Without AI,
template summaries are returned.

## Reports

Download a PDF from the Reports page, or GET /api/v1/reports/pdf. It is built
from stored records; an AI summary is optional and labelled.

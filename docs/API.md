# API

All routes except health need the X-API-Key header.

| Method | Path | Purpose |
|---|---|---|
| GET | /api/v1/health | Health Check |
| POST | /api/v1/assets | Register Asset |
| GET | /api/v1/assets | List Assets |
| GET | /api/v1/assets/{asset_id} | Get Asset |
| PATCH | /api/v1/assets/{asset_id} | Update Asset |
| DELETE | /api/v1/assets/{asset_id} | Delete Asset |
| POST | /api/v1/scans | Register Scan |
| GET | /api/v1/scans | List Scans |
| GET | /api/v1/scans/{scan_id} | Get Scan |
| PATCH | /api/v1/scans/{scan_id}/status | Update Scan Status |
| POST | /api/v1/scans/discover | Discover |
| POST | /api/v1/scans/{scan_id}/run | Run Queued Scan |
| POST | /api/v1/scans/{scan_id}/analyze | Analyze Scan |
| POST | /api/v1/findings | Register Finding |
| GET | /api/v1/findings | List Findings |
| GET | /api/v1/findings/{finding_id} | Get Finding |
| PATCH | /api/v1/findings/{finding_id} | Update Finding |
| GET | /api/v1/dashboard/summary | Dashboard Summary |
| GET | /api/v1/dashboard/risk | Asset Risk |
| GET | /api/v1/insights/priorities | Get Priorities |
| GET | /api/v1/insights/compare | Compare Scans |
| POST | /api/v1/insights/findings/{finding_id}/explain | Explain |
| POST | /api/v1/insights/summary | Summary |
| POST | /api/v1/insights/ask | Ask |
| GET | /api/v1/reports/pdf | Pdf Report |

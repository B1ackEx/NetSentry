# Security Notes

## Accepted dependency risk

**CVE-2026-137940 (Pillow 13.0.0)**, a crash in ImageMath divide/modulo.

- Fixed version 13.1.0 was not available from pip on 28 December 2026.
- NetSentry does not call ImageMath or accept image uploads. Pillow is only
  a dependency of ReportLab, used to build PDF reports.
- Action: upgrade and remove the audit exception once 13.1.0 is available.

## Scope

Run NetSentry on 127.0.0.1 only. It has no per-user accounts or TLS.

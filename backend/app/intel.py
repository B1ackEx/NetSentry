"""Service version detection (Nmap) and CVE lookup (NVD API 2.0)."""
import json
import re
import subprocess  # nosec B404
import time
import defusedxml.ElementTree as ET
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .config import settings

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_last_request = 0.0


class IntelError(Exception):
    pass


def to_cpe23(uri):
    """Convert cpe:/a:vendor:product:version. None if not specific enough."""
    parts = uri.removeprefix("cpe:/").split(":")
    if len(parts) < 4 or parts[0] != "a":
        return None
    vendor, product = parts[1], parts[2]
    version = re.fullmatch(r"(\d+(?:\.\d+)*)(p\d+)?", parts[3])
    if not version or not all(
            re.fullmatch(r"[a-z0-9_.\-]+", x) for x in (vendor, product)):
        return None
    number, update = version.group(1), version.group(2) or "*"
    return f"cpe:2.3:a:{vendor}:{product}:{number}:{update}:*:*:*:*:*:*"


def parse_nmap(xml_text):
    services = []
    for port in ET.fromstring(xml_text).iter("port"):
        state, service = port.find("state"), port.find("service")
        if state is None or state.get("state") != "open" or service is None:
            continue
        cpes = [to_cpe23(c.text or "") for c in service.findall("cpe")]
        services.append({
            "port": int(port.get("portid")),
            "name": service.get("name"),
            "product": service.get("product"),
            "version": service.get("version"),
            "cpe": next((c for c in cpes if c), None),
        })
    return services


def detect_services(ip, ports):
    command = ["nmap", "-Pn", "-sT", "-sV", "-p", ",".join(map(str, ports)),
               "--host-timeout", "90s", "-oX", "-", ip]
    try:
        done = subprocess.run(command, capture_output=True, text=True,  # nosec B603
                              timeout=120)
        if done.returncode:
            raise IntelError(done.stderr.strip() or "Nmap failed.")
        return parse_nmap(done.stdout)
    except (OSError, subprocess.TimeoutExpired, ET.ParseError,
            ValueError) as error:
        raise IntelError(str(error))


def parse_cve(cve):
    metrics = cve.get("metrics", {})
    score, severity = None, "info"
    for key in ("cvssMetricV31", "cvssMetricV40",
                "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            best = next((e for e in entries if e.get("type") == "Primary"),
                        entries[0])
            data = best["cvssData"]
            score = data.get("baseScore")
            label = data.get("baseSeverity") or best.get("baseSeverity") or ""
            if label.lower() in ("low", "medium", "high", "critical"):
                severity = label.lower()
            break
    text = next((d["value"] for d in cve.get("descriptions", [])
                 if d.get("lang") == "en"), "No description published.")
    return {"cve_id": cve["id"], "cvss_score": score, "severity": severity,
            "description": text,
            "reference_urls": [r["url"] for r in cve.get("references", [])][:5]}


def search_cves(cpe):
    """Only the CPE string is sent to NIST, never your IP addresses."""
    global _last_request
    key = settings.nvd_api_key
    delay = 0.7 if key else 6.5  # stay inside NVD rate limits
    time.sleep(max(0, _last_request + delay - time.monotonic()))
    url = f"{NVD_URL}?{urlencode({'cpeName': cpe})}&isVulnerable&noRejected"
    headers = {"User-Agent": "NetSentry"}
    if key:
        headers["apiKey"] = key.get_secret_value()
    try:
        with urlopen(Request(url, headers=headers), timeout=30) as response:  # nosec B310
            data = json.load(response)
        return [parse_cve(item["cve"]) for item in data["vulnerabilities"]]
    except (OSError, ValueError, KeyError) as error:
        raise IntelError(f"NVD lookup failed: {error}")
    finally:
        _last_request = time.monotonic()

import pytest

from pydantic import SecretStr

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import get_db
from app.main import app
from app.models import Base


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(settings, "api_key", SecretStr("test-admin"))
    monkeypatch.setattr(settings, "viewer_key", SecretStr("test-viewer"))
    monkeypatch.setattr(settings, "ai_api_key", None)
    from app.security import FAILURES
    FAILURES.clear()
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False
    )

    def override_get_db():
        db = TestingSessionLocal()

        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app, headers={"X-API-Key": "test-admin"}) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    engine.dispose()


def test_health_endpoint(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "online"


def test_register_asset(client):
    response = client.post(
        "/api/v1/assets",
        json={
            "ip_address": "192.168.56.10",
            "hostname": "lab-machine",
            "notes": "Local testing machine"
        }
    )

    assert response.status_code == 201
    assert response.json()["ip_address"] == "192.168.56.10"


def test_duplicate_asset_is_rejected(client):
    payload = {
        "ip_address": "192.168.56.11",
        "hostname": "test-machine"
    }

    first = client.post("/api/v1/assets", json=payload)
    second = client.post("/api/v1/assets", json=payload)

    assert first.status_code == 201
    assert second.status_code == 409


def test_public_ip_is_rejected(client):
    response = client.post(
        "/api/v1/assets",
        json={"ip_address": "8.8.8.8"}
    )

    assert response.status_code == 422


def test_scan_requires_existing_asset(client):
    response = client.post(
        "/api/v1/scans",
        json={
            "asset_id": 999,
            "scan_type": "port_scan"
        }
    )

    assert response.status_code == 404


def test_create_scan_and_finding(client):
    asset_response = client.post(
        "/api/v1/assets",
        json={"ip_address": "192.168.56.12"}
    )

    asset_id = asset_response.json()["id"]

    scan_response = client.post(
        "/api/v1/scans",
        json={
            "asset_id": asset_id,
            "scan_type": "port_scan"
        }
    )

    assert scan_response.status_code == 201
    assert scan_response.json()["status"] == "queued"

    scan_id = scan_response.json()["id"]

    finding_response = client.post(
        "/api/v1/findings",
        json={
            "asset_id": asset_id,
            "scan_id": scan_id,
            "title": "Outdated software detected",
            "description": "The installed service requires review.",
            "severity": "high",
            "cvss_score": 7.5,
            "cve_id": "CVE-2024-12345",
            "remediation": "Review the vendor security update."
        }
    )

    assert finding_response.status_code == 201
    assert finding_response.json()["severity"] == "high"


def test_dashboard_summary(client):
    response = client.get("/api/v1/dashboard/summary")

    assert response.status_code == 200

    data = response.json()

    assert "total_assets" in data
    assert "total_scans" in data
    assert "total_findings" in data
    assert "severity_breakdown" in data

@pytest.mark.parametrize("ip", [
    "0.0.0.0", "127.0.0.1", "169.254.1.1",
    "192.0.2.10", "224.0.0.1", "::1",
])
def test_non_lan_addresses_are_rejected(client, ip):
    response = client.post("/api/v1/assets", json={"ip_address": ip})
    assert response.status_code == 422


@pytest.mark.parametrize("ip", ["10.0.0.5", "172.16.4.2", "fd00::10"])
def test_lan_addresses_are_accepted(client, ip):
    response = client.post("/api/v1/assets", json={"ip_address": ip})
    assert response.status_code == 201


def test_duplicate_race_returns_409(client, monkeypatch):
    from sqlalchemy.orm import Session

    payload = {"ip_address": "192.168.56.20"}
    assert client.post("/api/v1/assets", json=payload).status_code == 201

    # Simulate a request that slips past the "already exists?" check
    monkeypatch.setattr(Session, "scalar", lambda *args, **kwargs: None)

    assert client.post("/api/v1/assets", json=payload).status_code == 409


def make_asset(client, ip):
    return client.post("/api/v1/assets", json={"ip_address": ip}).json()["id"]


def test_update_asset(client):
    url = f"/api/v1/assets/{make_asset(client, '10.0.0.1')}"
    result = client.patch(url, json={"category": "server"})
    assert result.json()["category"] == "server"
    assert client.patch(url, json={"status": None}).status_code == 422


def test_delete_asset_rules(client):
    empty = make_asset(client, "10.0.0.2")
    used = make_asset(client, "10.0.0.3")
    client.post("/api/v1/scans",
                json={"asset_id": used, "scan_type": "discovery"})
    assert client.delete(f"/api/v1/assets/{empty}").status_code == 204
    assert client.get(f"/api/v1/assets/{empty}").status_code == 404
    assert client.delete(f"/api/v1/assets/{used}").status_code == 409


def test_scan_status_flow(client):
    asset_id = make_asset(client, "10.0.0.4")
    scan = client.post("/api/v1/scans", json={
        "asset_id": asset_id, "scan_type": "discovery"}).json()
    url = f"/api/v1/scans/{scan['id']}/status"
    assert client.patch(url, json={"status": "completed"}).status_code == 409
    assert client.patch(url, json={"status": "running"}).status_code == 200
    done = client.patch(url, json={"status": "completed"})
    assert done.json()["completed_at"]


def test_finding_search_update_and_risk(client):
    asset_id = make_asset(client, "10.0.0.5")
    finding = client.post("/api/v1/findings", json={
        "asset_id": asset_id, "title": "Weak SMB setting",
        "description": "Test record", "severity": "high"}).json()
    found = client.get("/api/v1/findings?q=smb&sort=severity")
    assert found.headers["X-Total-Count"] == "1"
    assert client.get("/api/v1/dashboard/risk").json()[0]["score"] == 7
    client.patch(f"/api/v1/findings/{finding['id']}",
                 json={"status": "resolved"})
    assert client.get("/api/v1/dashboard/risk").json() == []


def test_missing_or_wrong_key(client):
    for key in ("", "wrong"):
        response = client.get("/api/v1/assets", headers={"X-API-Key": key})
        assert response.status_code == 401
    public = client.get("/api/v1/health", headers={"X-API-Key": ""})
    assert public.status_code == 200


def test_viewer_is_read_only(client):
    headers = {"X-API-Key": "test-viewer"}
    assert client.get("/api/v1/assets", headers=headers).status_code == 200
    response = client.post("/api/v1/assets", headers=headers,
                           json={"ip_address": "10.0.0.9"})
    assert response.status_code == 403


def test_unconfigured_server_rejects_requests(client, monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    assert client.get("/api/v1/assets").status_code == 503


def queue_scan(client, ip):
    body = {"asset_id": make_asset(client, ip), "scan_type": "port_scan"}
    return client.post("/api/v1/scans", json=body).json()["id"]


def test_run_scan_saves_results_once(client, monkeypatch):
    host = {"ip": "10.0.0.6", "up": True, "open_ports": []}
    monkeypatch.setattr("app.routers.scans.run_scan",
                        lambda *args: {"hosts": [host]})
    url = f"/api/v1/scans/{queue_scan(client, '10.0.0.6')}/run"
    result = client.post(url).json()
    assert result["status"] == "completed"
    assert result["results"]["up"] is True
    assert client.post(url).status_code == 409


def test_engine_failure_marks_scan_failed(client, monkeypatch):
    from app.engine import EngineError

    def broken(*args):
        raise EngineError("engine missing")

    monkeypatch.setattr("app.routers.scans.run_scan", broken)
    scan_id = queue_scan(client, "10.0.0.7")
    result = client.post(f"/api/v1/scans/{scan_id}/run").json()
    assert result["status"] == "failed"


def test_discovery_registers_hosts(client, monkeypatch):
    monkeypatch.setattr(
        "app.routers.scans.run_scan",
        lambda *args: {"hosts": [{"ip": "10.0.0.8", "up": True}]})
    result = client.post("/api/v1/scans/discover",
                         json={"cidr": "10.0.0.0/24"})
    assert result.json()["added"] == ["10.0.0.8"]


def test_analyze_creates_potential_findings_once(client, monkeypatch):
    host = {"ip": "10.0.0.20", "up": True,
            "open_ports": [{"port": 22, "banner": ""}]}
    service = {"port": 22, "product": "OpenSSH", "version": "9.2p1",
               "cpe": "test-cpe"}
    match = {"cve_id": "CVE-2000-0001", "cvss_score": 7.5,
             "severity": "high", "description": "Test record",
             "reference_urls": []}
    base = "app.routers.scans."
    monkeypatch.setattr(base + "run_scan", lambda *a: {"hosts": [host]})
    monkeypatch.setattr(base + "detect_services", lambda *a: [dict(service)])
    monkeypatch.setattr(base + "search_cves", lambda cpe: [dict(match)])
    url = f"/api/v1/scans/{queue_scan(client, '10.0.0.20')}"
    client.post(url + "/run")
    assert client.post(url + "/analyze").json()["findings_added"] == 1
    assert client.post(url + "/analyze").json()["findings_added"] == 0
    assert client.get("/api/v1/dashboard/risk").json() == []


def test_confirming_needs_a_note(client):
    finding = client.post("/api/v1/findings", json={
        "asset_id": make_asset(client, "10.0.0.21"),
        "title": "Manual check", "description": "Test record"}).json()
    url = f"/api/v1/findings/{finding['id']}"
    body = {"verification": "confirmed"}
    assert client.patch(url, json=body).status_code == 422
    body["verification_note"] = "Checked the installed package version."
    assert client.patch(url, json=body).json()["verification"] == "confirmed"


def add_finding(client, ip, **extra):
    asset = client.post("/api/v1/assets",
                        json={"ip_address": ip, **extra}).json()["id"]
    return client.post("/api/v1/findings", json={
        "asset_id": asset, "title": "Test finding",
        "description": "Test record", "severity": "high"}).json()["id"]


def test_priority_uses_asset_importance(client):
    add_finding(client, "10.0.1.1", criticality="low")
    important = add_finding(client, "10.0.1.2", criticality="critical")
    top = client.get("/api/v1/insights/priorities").json()[0]
    assert top["finding_id"] == important


def test_explain_works_without_ai(client):
    url = f"/api/v1/insights/findings/{add_finding(client, '10.0.1.3')}"
    assert client.post(url + "/explain").json()["source"] == "template"


def test_ai_explanation_is_cached(client, monkeypatch):
    calls = []
    monkeypatch.setattr("app.routers.insights.ask_ai",
                        lambda *a: (calls.append(a) or "Explained", None))
    url = f"/api/v1/insights/findings/{add_finding(client, '10.0.1.4')}"
    for _ in range(2):
        assert client.post(url + "/explain").json()["source"] == "ai"
    assert len(calls) == 1


def test_summary_and_questions_have_fallback(client):
    add_finding(client, "10.0.1.5")
    for path, body in (("summary", None),
                       ("ask", {"question": "What should I fix first?"})):
        result = client.post(f"/api/v1/insights/{path}", json=body).json()
        assert "1 open findings" in result["text"]


def test_private_details_are_redacted():
    from app.ai import redact

    text = redact("Lab-PC at 192.168.1.5 and fd00::10", ["lab-pc"])
    assert text == "[host] at [address] and [address]"


def test_compare_only_ports_checked_twice():
    from app.analysis import compare

    old = {"ports_requested": "22,80", "open_ports": [{"port": 80}]}
    new = {"ports_requested": "22,443",
           "open_ports": [{"port": 22}, {"port": 443}]}
    result = compare(old, new)
    assert result["newly_open"] == [22]
    assert result["no_longer_open"] == []


def test_dashboard_page_is_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "NetSentry" in response.text


def test_pdf_report_handles_hostile_text(client):
    asset = make_asset(client, "10.0.2.1")
    client.post("/api/v1/findings", json={
        "asset_id": asset, "title": "<b>unclosed & odd",
        "description": "<script>test</script>"})
    response = client.get("/api/v1/reports/pdf")
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")


def test_report_needs_a_key(client):
    response = client.get("/api/v1/reports/pdf", headers={"X-API-Key": ""})
    assert response.status_code == 401


def test_security_headers(client):
    headers = client.get("/").headers
    assert headers["X-Frame-Options"] == "DENY"
    assert "script-src 'self'" in headers["Content-Security-Policy"]


def test_unknown_host_is_rejected(client):
    response = client.get("/api/v1/health", headers={"Host": "evil.example"})
    assert response.status_code == 400


def test_repeated_wrong_keys_are_limited(client):
    for _ in range(10):
        client.get("/api/v1/assets", headers={"X-API-Key": "wrong"})
    assert client.get("/api/v1/assets").status_code == 429


def test_full_workflow(client, monkeypatch):
    base = "app.routers.scans."
    host = {"ip": "10.0.3.1", "up": True,
            "open_ports": [{"port": 22, "banner": ""}]}
    service = {"port": 22, "product": "OpenSSH", "version": "9.2",
               "cpe": "test-cpe"}
    match = {"cve_id": "CVE-2000-0002", "cvss_score": 8.0, "severity": "high",
             "description": "Test record", "reference_urls": []}
    monkeypatch.setattr(base + "run_scan", lambda *a: {"hosts": [host]})
    monkeypatch.setattr(base + "detect_services", lambda *a: [dict(service)])
    monkeypatch.setattr(base + "search_cves", lambda cpe: [dict(match)])
    scan = f"/api/v1/scans/{queue_scan(client, '10.0.3.1')}"
    assert client.post(scan + "/run").json()["status"] == "completed"
    assert client.post(scan + "/analyze").json()["findings_added"] == 1
    top = client.get("/api/v1/insights/priorities").json()
    assert top[0]["cve_id"] == "CVE-2000-0002"
    report = client.get("/api/v1/reports/pdf")
    assert report.content.startswith(b"%PDF")


def test_background_scan(client, monkeypatch):
    host = {"ip": "10.0.4.1", "up": True, "open_ports": []}
    monkeypatch.setattr("app.routers.scans.run_scan",
                        lambda *a: {"hosts": [host]})
    url = f"/api/v1/scans/{queue_scan(client, '10.0.4.1')}"
    started = client.post(url + "/run?background=true")
    assert started.json()["status"] == "running"
    assert client.get(url).json()["status"] == "completed"


def test_unexpected_error_marks_scan_failed(client, monkeypatch):
    monkeypatch.setattr("app.routers.scans.run_scan", lambda *a: {})
    url = f"/api/v1/scans/{queue_scan(client, '10.0.4.2')}"
    assert client.post(url + "/run").json()["status"] == "failed"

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

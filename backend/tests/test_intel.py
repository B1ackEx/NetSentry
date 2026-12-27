from app.intel import parse_cve, parse_nmap, to_cpe23


def test_cpe_conversion():
    assert to_cpe23("cpe:/a:openbsd:openssh:9.2p1") == (
        "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*")
    assert to_cpe23("cpe:/a:openbsd:openssh") is None
    assert to_cpe23("cpe:/o:linux:linux_kernel:6.1") is None


def test_parse_nmap():
    xml = """<nmaprun><host><ports><port portid="80">
    <state state="open"/>
    <service name="http" product="nginx" version="1.24.0">
    <cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe></service>
    </port></ports></host></nmaprun>"""
    service = parse_nmap(xml)[0]
    assert service["port"] == 80 and ":nginx:1.24.0:" in service["cpe"]


def test_parse_cve():
    result = parse_cve({
        "id": "CVE-2000-0001",
        "descriptions": [{"lang": "en", "value": "Test"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}})
    assert (result["severity"], result["cvss_score"]) == ("critical", 9.8)


def test_xml_entities_are_rejected():
    from defusedxml import EntitiesForbidden

    xml = '<!DOCTYPE a [<!ENTITY x "y">]><nmaprun>&x;</nmaprun>'
    try:
        parse_nmap(xml)
        raise AssertionError("entity was accepted")
    except EntitiesForbidden:
        pass


def test_ai_address_must_be_https():
    from pydantic import ValidationError
    from app.config import Settings

    try:
        Settings(ai_base_url="file:///etc/passwd")
        raise AssertionError("unsafe address was accepted")
    except ValidationError:
        pass

from fastapi.testclient import TestClient
from app.features import extract_features
from app.main import app

client = TestClient(app)
HEADERS = {"X-API-Key": "phishguard-demo-key-2027"}

def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

def test_feature_extraction_lookalike():
    f = extract_features("http://secure-paypa1-login.xyz/verify")
    assert f["is_brand_lookalike"] == 1
    assert f["suspicious_tld"] == 1
    assert f["suspicious_token_count"] >= 2

def test_allowlist_override():
    r = client.post("/api/v1/check", json={"url": "https://google.com/search?q=test"}, headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["verdict"] == "safe"
    assert r.json()["source"] == "allowlist"

def test_blocklist_override():
    r = client.post("/api/v1/check", json={"url": "http://secure-paypa1-verify.xyz/login"}, headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["verdict"] == "phishing"
    assert r.json()["source"] == "blocklist"
    assert len(r.json()["reasons"]) >= 2

def test_missing_api_key_rejected():
    r = client.post("/api/v1/check", json={"url": "https://example.com"})
    assert r.status_code == 401

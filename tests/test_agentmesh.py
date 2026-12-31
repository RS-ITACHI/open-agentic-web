from fastapi.testclient import TestClient
from app import app

client = TestClient(app)


def test_well_known_manifests():
    r = client.get("/.well-known/agent.json")
    assert r.status_code == 200
    data = r.json()
    assert data["agent_id"] == "agentmesh-gateway"
    assert "signature" in data
    assert len(data["capabilities"]) >= 4

    c = client.get("/.well-known/agent-consent.json")
    assert c.status_code == 200
    assert c.json()["default_policy"] == "explicit-opt-in"


def test_register_grant_invoke_and_revoke():
    reg = client.post("/api/agents/register", json={
        "agent_id": "test-open-agent",
        "name": "Test Open Agent",
        "provider": "Team Itachi_rs",
        "capabilities": ["doc.verify"],
    })
    assert reg.status_code == 200

    # Without valid consent -> 403
    bad = client.post("/api/invoke", json={
        "agent_id": "test-open-agent",
        "capability": "doc.verify",
        "consent_token": "fake.token",
        "payload": {"doc": "spec"},
    })
    assert bad.status_code == 403

    # Grant scoped consent
    g = client.post("/api/consent/grant", json={
        "principal": "rhinkar.shah@iitgn.ac.in",
        "agent_id": "test-open-agent",
        "scopes": ["doc.verify"],
        "ttl_seconds": 120,
    })
    assert g.status_code == 200
    token = g.json()["consent_token"]
    grant_id = g.json()["grant"]["grant_id"]

    # Invoke succeeds and appends to hash-chained audit ledger
    ok = client.post("/api/invoke", json={
        "agent_id": "test-open-agent",
        "capability": "doc.verify",
        "consent_token": token,
        "payload": {"doc": "spec"},
    })
    assert ok.status_code == 200
    assert ok.json()["status"] == "executed"
    assert ok.json()["result"]["audit_index"] >= 1

    # Revoke and confirm subsequent invoke fails
    rev = client.post(f"/api/consent/revoke/{grant_id}")
    assert rev.status_code == 200
    after = client.post("/api/invoke", json={
        "agent_id": "test-open-agent",
        "capability": "doc.verify",
        "consent_token": token,
        "payload": {"doc": "spec"},
    })
    assert after.status_code == 403

"""
AgentMesh Open Protocol — Open Agentic Web Discovery, Consent & Verifiable Invocation Gateway
Built by Rhinkar Shah (Team Itachi_rs) for the Open Agentic Web Challenge (AWS / Mozilla / Cognizant / MIT).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

APP_VERSION = "1.0.0"
SIGNING_SECRET = secrets.token_hex(32)
STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(
    title="AgentMesh — Open Agentic Web Gateway",
    version=APP_VERSION,
    description="Open discovery (/.well-known/agent.json), scoped cryptographic consent, and auditable agent-to-agent invocation.",
)

# In-memory federated registry & audit ledger (seeded with 3 open reference agents)
AGENTS: Dict[str, Dict[str, Any]] = {
    "agentmesh-gateway": {
        "agent_id": "agentmesh-gateway",
        "name": "AgentMesh Reference Gateway",
        "version": APP_VERSION,
        "provider": "Team Itachi_rs",
        "endpoint": "/api/invoke",
        "capabilities": ["discovery", "consent.verify", "audit.read"],
        "protocols": ["open-agentic-web/1.0", "a2a-card/1.0", "mcp-http/1.0"],
        "trust_tier": "verified",
        "registered_at": int(time.time()),
    },
    "open-research-crawler": {
        "agent_id": "open-research-crawler",
        "name": "Open Research Citation Agent",
        "version": "1.0.0",
        "provider": "Open Web Collective",
        "endpoint": "/api/invoke",
        "capabilities": ["web.summarize", "citation.verify"],
        "protocols": ["open-agentic-web/1.0"],
        "trust_tier": "community",
        "registered_at": int(time.time()),
    },
    "civic-accessibility-auditor": {
        "agent_id": "civic-accessibility-auditor",
        "name": "WCAG & Agent-Readiness Auditor",
        "version": "1.0.0",
        "provider": "Mozilla Open Web Demo",
        "endpoint": "/api/invoke",
        "capabilities": ["wcag.audit", "schema.validate"],
        "protocols": ["open-agentic-web/1.0", "a2a-card/1.0"],
        "trust_tier": "verified",
        "registered_at": int(time.time()),
    },
}

CONSENT_GRANTS: Dict[str, Dict[str, Any]] = {}
AUDIT_LEDGER: List[Dict[str, Any]] = []


class AgentRegistration(BaseModel):
    agent_id: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    provider: str = Field(default="Independent Builder")
    endpoint: str = Field(default="/api/invoke")
    capabilities: List[str] = Field(..., min_length=1)
    protocols: List[str] = Field(default_factory=lambda: ["open-agentic-web/1.0"])


class ConsentRequest(BaseModel):
    principal: str = Field(..., description="Human or organization granting consent")
    agent_id: str = Field(..., description="Target agent receiving scoped capability")
    scopes: List[str] = Field(..., min_length=1)
    ttl_seconds: int = Field(default=300, ge=10, le=86400)


class InvokeRequest(BaseModel):
    agent_id: str
    capability: str
    consent_token: str
    payload: Dict[str, Any] = Field(default_factory=dict)


def _sign(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(SIGNING_SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()


@app.get("/")
def index():
    idx = STATIC_DIR / "index.html"
    if idx.exists():
        return FileResponse(idx)
    return {"name": "AgentMesh Open Protocol", "status": "ok"}


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": APP_VERSION,
        "agents_count": len(AGENTS),
        "active_grants": sum(1 for g in CONSENT_GRANTS.values() if not g["revoked"] and g["expires_at"] > time.time()),
        "audit_entries": len(AUDIT_LEDGER),
    }


@app.get("/.well-known/agent.json")
def well_known_agent():
    manifest = {
        "schema": "https://openagenticweb.org/schemas/agent-card-v1.json",
        "agent_id": "agentmesh-gateway",
        "name": "AgentMesh Open Protocol Gateway",
        "version": APP_VERSION,
        "author": "Rhinkar Shah (Team Itachi_rs)",
        "protocols": ["open-agentic-web/1.0", "a2a-card/1.0", "mcp-http/1.0"],
        "endpoints": {
            "discover": "/api/agents/discover",
            "register": "/api/agents/register",
            "consent_grant": "/api/consent/grant",
            "invoke": "/api/invoke",
            "audit": "/api/audit",
        },
        "capabilities": sorted({cap for a in AGENTS.values() for cap in a["capabilities"]}),
        "consent_required": True,
    }
    manifest["signature"] = _sign(manifest)
    return JSONResponse(manifest)


@app.get("/.well-known/agent-consent.json")
def well_known_consent():
    return {
        "schema": "https://openagenticweb.org/schemas/consent-policy-v1.json",
        "default_policy": "explicit-opt-in",
        "max_ttl_seconds": 86400,
        "revocable": True,
        "audit_logging": "immutable-hash-chain",
    }


@app.get("/api/agents/discover")
def discover_agents(capability: Optional[str] = None, protocol: Optional[str] = None):
    results = list(AGENTS.values())
    if capability:
        results = [a for a in results if capability in a["capabilities"]]
    if protocol:
        results = [a for a in results if protocol in a["protocols"]]
    return {"count": len(results), "agents": results}


@app.post("/api/agents/register")
def register_agent(req: AgentRegistration):
    record = {
        "agent_id": req.agent_id,
        "name": req.name,
        "version": "1.0.0",
        "provider": req.provider,
        "endpoint": req.endpoint,
        "capabilities": sorted(set(req.capabilities)),
        "protocols": req.protocols,
        "trust_tier": "community",
        "registered_at": int(time.time()),
    }
    AGENTS[req.agent_id] = record
    return {"status": "registered", "agent": record}


@app.post("/api/consent/grant")
def grant_consent(req: ConsentRequest):
    if req.agent_id not in AGENTS:
        raise HTTPException(status_code=404, detail=f"Unknown agent_id: {req.agent_id}")
    grant_id = f"oaw_{secrets.token_hex(12)}"
    now = int(time.time())
    grant = {
        "grant_id": grant_id,
        "principal": req.principal,
        "agent_id": req.agent_id,
        "scopes": sorted(set(req.scopes)),
        "issued_at": now,
        "expires_at": now + req.ttl_seconds,
        "revoked": False,
    }
    sig = _sign(grant)
    token = f"{grant_id}.{sig[:24]}"
    grant["token"] = token
    CONSENT_GRANTS[token] = grant
    return {"status": "granted", "consent_token": token, "grant": grant}


@app.post("/api/consent/revoke/{grant_id}")
def revoke_consent(grant_id: str):
    for g in CONSENT_GRANTS.values():
        if g["grant_id"] == grant_id:
            g["revoked"] = True
            return {"status": "revoked", "grant_id": grant_id}
    raise HTTPException(status_code=404, detail="Grant not found")


@app.post("/api/invoke")
def invoke_agent(req: InvokeRequest):
    if req.agent_id not in AGENTS:
        raise HTTPException(status_code=404, detail="Agent not found")
    agent = AGENTS[req.agent_id]
    if req.capability not in agent["capabilities"]:
        raise HTTPException(status_code=400, detail=f"Agent {req.agent_id} does not support {req.capability}")

    grant = CONSENT_GRANTS.get(req.consent_token)
    if not grant:
        raise HTTPException(status_code=403, detail="Invalid consent token")
    if grant["revoked"]:
        raise HTTPException(status_code=403, detail="Consent token has been revoked")
    if grant["expires_at"] < time.time():
        raise HTTPException(status_code=403, detail="Consent token expired")
    if grant["agent_id"] != req.agent_id or req.capability not in grant["scopes"]:
        raise HTTPException(status_code=403, detail="Consent token does not authorize this agent/capability")

    prev_hash = AUDIT_LEDGER[-1]["entry_hash"] if AUDIT_LEDGER else "0" * 64
    entry = {
        "index": len(AUDIT_LEDGER) + 1,
        "timestamp": int(time.time()),
        "principal": grant["principal"],
        "agent_id": req.agent_id,
        "capability": req.capability,
        "payload_sha256": hashlib.sha256(json.dumps(req.payload, sort_keys=True).encode()).hexdigest(),
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
    AUDIT_LEDGER.append(entry)

    return {
        "status": "executed",
        "agent_id": req.agent_id,
        "capability": req.capability,
        "result": {
            "verified_principal": grant["principal"],
            "echo_keys": sorted(req.payload.keys()),
            "audit_index": entry["index"],
            "audit_hash": entry["entry_hash"],
        },
    }


@app.get("/api/audit")
def get_audit_ledger():
    return {"count": len(AUDIT_LEDGER), "entries": AUDIT_LEDGER[-50:]}

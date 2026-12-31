# AgentMesh — Open Agentic Web Discovery, Consent & Verifiable Invocation Gateway

**Team:** Itachi_rs  
**Builder:** Rhinkar Shah (`rhinkar.shah@iitgn.ac.in` · GitHub: `@RS-ITACHI`)  
**Hackathon:** Open Agentic Web Challenge (AWS / Mozilla / Cognizant / MIT — Devpost)

## Inspiration
Autonomous web agents need open, interoperable infrastructure—not walled gardens. Today, websites lack a standard way to advertise agent-callable capabilities, enforce granular human consent, and maintain a tamper-evident audit trail of agent actions.

## What It Does
**AgentMesh** provides a lightweight, zero-lock-in Open Agentic Web gateway:
1. **Signed Agent Discovery (`/.well-known/agent.json`)**: Publishes a cryptographically signed Agent Card listing capabilities, supported protocols (`open-agentic-web/1.0`, `a2a-card/1.0`, `mcp-http/1.0`), and consent policy (`/.well-known/agent-consent.json`).
2. **Scoped Human Consent (`/api/consent/grant` & `/api/consent/revoke`)**: Mints time-bounded, capability-scoped HMAC-SHA256 consent tokens that can be revoked immediately.
3. **Verifiable Invocation & Hash-Chained Audit Ledger (`/api/invoke`, `/api/audit`)**: Rejects unauthorized or expired agent calls and records every approved invocation in a SHA-256 hash-chained audit ledger.
4. **Interactive Open Web Console (`/`)**: Lets humans and developers test discovery, mint consent tokens, and inspect live audited invocations in one click.

## Quickstart
```bash
pip install fastapi uvicorn pytest httpx
python -m pytest -q
uvicorn app:app --reload --port 8011
```

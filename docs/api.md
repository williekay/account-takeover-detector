# API notes

GET /health /metrics /assessments?account_id=&decision=&limit=&offset= /accounts/{id}/profile. POST /assess, /assess/batch {events}, /confirm-mfa, /accounts/{id}/revoke-device, /accounts/{id}/trust-network, /blocklist, /blocklist/remove, /seed, /evaluate. Legacy CLI: python -m account_takeover_detector events.jsonl.

All responses are JSON. List endpoints accept `limit`/`offset` and return `{items, total, limit, offset}`. Errors return `{error, detail}` (400 validation, 404 not_found, 409 conflict). `GET /health` and `GET /metrics` exist on every service. Seed/demo data is synthetic and labelled in the payloads.

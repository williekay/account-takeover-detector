# Architecture

Streaming scorer: profile signals (device/network/IP/hour/travel) plus context signals no single account can see (failure bursts, credential stuffing, device velocity). Learning is gated to allowed or MFA-confirmed logins. The service persists assessments and operator lists; profiles rebuild from allowed logins.

Layers, outside in: `cli.py` / `api.py` (transport) -> `service.py` (validation, orchestration, metrics, structured logging) -> domain core (pure rules/state machines) and `repository.py` (SQLite). `config.py` loads env/JSON config, `errors.py` defines typed errors mapped to HTTP status codes and CLI exit code 2, `observability.py` provides JSON-lines logging plus counters behind `/metrics`. Python 3.11+ standard library only.

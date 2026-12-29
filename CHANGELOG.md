# Changelog

## 0.2.0

- Device-velocity signal, operator blocklisted_ip, trusted-network suppression; MFA-confirmed learning, device revocation, stale-trust pruning, profile summaries; validation. Synthetic unchanged: precision 75.8%, recall 89.3%, FPR 0.72%.
- SQLite assessments + persisted blocklist/trusted networks; batch; HTTP API; CLI with legacy JSONL preserved; config; typed errors; structured logging.
- Dockerfile, docker-compose, Makefile, .env.example, docs/, CI Python 3.11/3.12. Tests 22 -> 52.

## 0.1.0

- Initial release: domain core, demo, tests, CI.

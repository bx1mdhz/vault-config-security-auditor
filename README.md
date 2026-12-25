# Vault Config Security Auditor

Offline HashiCorp Vault config security auditor: TLS, audit devices, seal, lease/token TTLs and root-token hygiene. Flask UI on port 3131, CLI, SQLite history and Markdown reports.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (35)

- [high] Vault listener binds to 0.0.0.0 (network)
- [critical] api_addr uses plain HTTP (network)
- [high] cluster_addr uses plain HTTP (network)
- [high] X-Forwarded-For trusted from 0.0.0.0 (network)
- [medium] proxy_protocol_behavior is use_always (network)
- [critical] TLS is disabled on the listener (tls)
- [high] Old TLS minimum version allowed (tls)
- [high] No TLS certificate file configured (tls)
- [high] No TLS key file configured (tls)
- [medium] No client CA file (no mTLS option) (tls)
- [critical] Vault dev mode is enabled (operations)
- [high] disable_mlock is true (secrets may swap to disk) (operations)
- [medium] Vault UI is enabled (operations)
- [low] Log level is debug/trace (operations)
- [low] Log format is not JSON (operations)
- [medium] Storage backend is file (no HA) (storage)
- [medium] No HA storage configured (storage)
- [medium] Seal type is Shamir (manual unseal keys) (seal)
- [medium] disable_sealwrap is true (seal)
- [critical] No audit device enabled (audit)
- [critical] Audit log_raw is true (secrets in audit log) (audit)
- [medium] Default lease TTL over 24 hours (leases)
- [medium] Max lease TTL over 30 days (leases)
- [high] Token TTL over 24 hours (leases)
- [critical] Root token is in daily use (auth)
- [critical] Root policy assigned to a normal identity (auth)
- [medium] userpass auth is enabled (auth)
- [high] LDAP auth uses insecure TLS (auth)
- [high] Unauthenticated metrics access is allowed (telemetry)
- [high] Unauthenticated pprof access is allowed (telemetry)
- [low] No plugin directory configured (operations)
- [medium] Raft snapshot schedule is off (storage)
- [high] Backups are not encrypted (storage)
- [high] Config file is world-writable (777) (operations)
- [medium] Vault minor version under 16 (operations)

## License

MIT — see [LICENSE](LICENSE).

"""Vault Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'listener-all', 'title': 'Vault listener binds to 0.0.0.0', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'listener_address', 'values': ['0.0.0.0'], 'good': '10.0.0.10:8200', 'fix': 'Bind the listener to a private interface behind your load balancer.'}, {'id': 'api-addr-http', 'title': 'api_addr uses plain HTTP', 'severity': 'critical', 'category': 'network', 'kind': 'contains', 'key': 'api_addr', 'values': ['http://'], 'good': 'https://vault.internal:8200', 'fix': 'Set api_addr to the HTTPS address clients should use.'}, {'id': 'cluster-addr-http', 'title': 'cluster_addr uses plain HTTP', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'cluster_addr', 'values': ['http://'], 'good': 'https://vault1.internal:8201', 'fix': 'Set cluster_addr to HTTPS for node-to-node traffic.'}, {'id': 'x-forwarded-all', 'title': 'X-Forwarded-For trusted from 0.0.0.0', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'x_forwarded_for_authorized_addrs', 'values': ['0.0.0.0'], 'good': '10.0.5.0/24', 'fix': 'Trust X-Forwarded-For only from your load balancer subnet.'}, {'id': 'proxy-protocol-always', 'title': 'proxy_protocol_behavior is use_always', 'severity': 'medium', 'category': 'network', 'kind': 'eq', 'key': 'proxy_protocol_behavior', 'values': ['use_always'], 'good': 'deny_unauthorized', 'fix': 'Use deny_unauthorized unless every client is a trusted proxy.'}, {'id': 'tls-disable', 'title': 'TLS is disabled on the listener', 'severity': 'critical', 'category': 'tls', 'kind': 'eq', 'key': 'tls_disable', 'values': ['true', '1'], 'good': 'false', 'fix': 'Set tls_disable = false and configure certificates.'}, {'id': 'tls-min-old', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls10', 'tls11', 'sslv3'], 'good': 'tls12', 'fix': 'Set tls_min_version to tls12 or newer.'}, {'id': 'tls-cert-missing', 'title': 'No TLS certificate file configured', 'severity': 'high', 'category': 'tls', 'kind': 'missing', 'key': 'tls_cert_file', 'values': [], 'good': '/etc/vault/tls.crt', 'fix': 'Set tls_cert_file to a valid certificate chain.'}, {'id': 'tls-key-missing', 'title': 'No TLS key file configured', 'severity': 'high', 'category': 'tls', 'kind': 'missing', 'key': 'tls_key_file', 'values': [], 'good': '/etc/vault/tls.key', 'fix': 'Set tls_key_file and restrict it to the vault user.'}, {'id': 'client-ca-missing', 'title': 'No client CA file (no mTLS option)', 'severity': 'medium', 'category': 'tls', 'kind': 'missing', 'key': 'tls_client_ca_file', 'values': [], 'good': '/etc/vault/client-ca.pem', 'fix': 'Set tls_client_ca_file if clients authenticate with certificates.'}, {'id': 'dev-mode', 'title': 'Vault dev mode is enabled', 'severity': 'critical', 'category': 'operations', 'kind': 'eq', 'key': 'dev_mode', 'values': ['true'], 'good': 'false', 'fix': 'Never run -dev outside a laptop; it stores everything in memory, unsealed.'}, {'id': 'disable-mlock', 'title': 'disable_mlock is true (secrets may swap to disk)', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'disable_mlock', 'values': ['true'], 'good': 'false', 'fix': 'Keep mlock enabled so secrets are not swapped.'}, {'id': 'ui-enabled', 'title': 'Vault UI is enabled', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'ui', 'values': ['true'], 'good': 'false', 'fix': 'Disable the UI or expose it only on a management network.'}, {'id': 'log-level-debug', 'title': 'Log level is debug/trace', 'severity': 'low', 'category': 'operations', 'kind': 'contains', 'key': 'log_level', 'values': ['debug', 'trace'], 'good': 'info', 'fix': 'Use info in production.'}, {'id': 'log-format-standard', 'title': 'Log format is not JSON', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'log_format', 'values': ['standard'], 'good': 'json', 'fix': 'Set log_format = json for central collection.'}, {'id': 'storage-file', 'title': 'Storage backend is file (no HA)', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'storage_type', 'values': ['file'], 'good': 'raft', 'fix': 'Use integrated raft storage (or Consul) for HA.'}, {'id': 'ha-storage-missing', 'title': 'No HA storage configured', 'severity': 'medium', 'category': 'storage', 'kind': 'missing', 'key': 'ha_storage_type', 'values': [], 'good': 'raft', 'fix': 'Configure HA storage so a node loss is not an outage.'}, {'id': 'seal-shamir', 'title': 'Seal type is Shamir (manual unseal keys)', 'severity': 'medium', 'category': 'seal', 'kind': 'eq', 'key': 'seal_type', 'values': ['shamir'], 'good': 'awskms', 'fix': 'Prefer auto-unseal (KMS/transit) with tightly scoped permissions.'}, {'id': 'disable-sealwrap', 'title': 'disable_sealwrap is true', 'severity': 'medium', 'category': 'seal', 'kind': 'eq', 'key': 'disable_sealwrap', 'values': ['true'], 'good': 'false', 'fix': 'Keep seal wrap enabled for extra protection of stored data.'}, {'id': 'audit-device-missing', 'title': 'No audit device enabled', 'severity': 'critical', 'category': 'audit', 'kind': 'missing', 'key': 'audit_device', 'values': [], 'good': 'file:/var/log/vault/audit.log', 'fix': 'Enable at least one audit device; Vault refuses requests if audit fails.'}, {'id': 'audit-log-raw', 'title': 'Audit log_raw is true (secrets in audit log)', 'severity': 'critical', 'category': 'audit', 'kind': 'eq', 'key': 'audit_log_raw', 'values': ['true'], 'good': 'false', 'fix': 'Set log_raw = false so secret values stay hashed.'}, {'id': 'default-lease-long', 'title': 'Default lease TTL over 24 hours', 'severity': 'medium', 'category': 'leases', 'kind': 'gt', 'key': 'default_lease_ttl_hours', 'values': ['24'], 'good': '12', 'fix': 'Shorten default_lease_ttl; short-lived secrets are safer.'}, {'id': 'max-lease-long', 'title': 'Max lease TTL over 30 days', 'severity': 'medium', 'category': 'leases', 'kind': 'gt', 'key': 'max_lease_ttl_hours', 'values': ['720'], 'good': '168', 'fix': 'Cap max_lease_ttl at a week or less where possible.'}, {'id': 'token-ttl-long', 'title': 'Token TTL over 24 hours', 'severity': 'high', 'category': 'leases', 'kind': 'gt', 'key': 'token_ttl_hours', 'values': ['24'], 'good': '8', 'fix': 'Issue short token TTLs and renew, instead of long-lived tokens.'}, {'id': 'root-token-in-use', 'title': 'Root token is in daily use', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'root_token_in_use', 'values': ['true'], 'good': 'false', 'fix': 'Revoke the root token after setup; generate one only for break-glass.'}, {'id': 'root-policy-assigned', 'title': 'Root policy assigned to a normal identity', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'root_policy_assigned', 'values': ['true'], 'good': 'false', 'fix': 'Never assign the root policy; write least-privilege policies.'}, {'id': 'userpass-enabled', 'title': 'userpass auth is enabled', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'userpass_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Prefer OIDC/LDAP with MFA over local passwords.'}, {'id': 'ldap-insecure-tls', 'title': 'LDAP auth uses insecure TLS', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'ldap_insecure_tls', 'values': ['true'], 'good': 'false', 'fix': 'Set insecure_tls = false and pin the LDAP CA.'}, {'id': 'unauth-metrics', 'title': 'Unauthenticated metrics access is allowed', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'telemetry_unauthenticated_metrics_access', 'values': ['true'], 'good': 'false', 'fix': 'Require a token for /v1/sys/metrics.'}, {'id': 'unauth-pprof', 'title': 'Unauthenticated pprof access is allowed', 'severity': 'high', 'category': 'telemetry', 'kind': 'eq', 'key': 'unauthenticated_pprof_access', 'values': ['true'], 'good': 'false', 'fix': 'Keep pprof behind authentication.'}, {'id': 'plugin-dir-missing', 'title': 'No plugin directory configured', 'severity': 'low', 'category': 'operations', 'kind': 'missing', 'key': 'plugin_directory', 'values': [], 'good': '/etc/vault/plugins', 'fix': 'Set plugin_directory and checksum-register plugins.'}, {'id': 'snapshots-off', 'title': 'Raft snapshot schedule is off', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'snapshot_schedule_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Schedule snapshots and test restoring them.'}, {'id': 'backup-unencrypted', 'title': 'Backups are not encrypted', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'backup_encrypted', 'values': ['false'], 'good': 'true', 'fix': 'Encrypt snapshot backups before they leave the host.'}, {'id': 'config-perms', 'title': 'Config file is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'config_file_permissions', 'values': ['777'], 'good': '0640', 'fix': 'Set config permissions to 0640 owned by vault.'}, {'id': 'version-old', 'title': 'Vault minor version under 16', 'severity': 'medium', 'category': 'operations', 'kind': 'lt', 'key': 'vault_minor_version', 'values': ['16'], 'good': '19', 'fix': 'Upgrade Vault; old minors miss security fixes.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|private_key|presharedkey|secret|cookie|token|api_key|apikey|basic_auth_password|bearer_token|oauth2_client_secret)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",").strip('"').strip("'")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}

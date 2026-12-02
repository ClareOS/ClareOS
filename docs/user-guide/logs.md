# Logs, Audit Trail & History

ClareOS separates telemetry into specialized logs across **Monitoring & Alerts**, **Deployment History**, **Versions & Rollbacks**, **Worker Proxy**, and **Security & Identity**.

---

## 1. Deployment & Queue Attempts (`Monitoring & Alerts → Deployment & Queue Logs`)

Shows the 40 most recent per-account upload attempts (`deployment_attempts`), including:
- Timestamp, target Cloudflare account, and Worker script name
- Attempt number (`#1`, `#2`, etc.)
- Upstream Cloudflare HTTP status code and `CF-Ray` ID (essential when opening Cloudflare Support tickets)
- Result status and redacted error message

---

## 2. Application Audit Logs (`Monitoring & Alerts → Application Audit Logs`)

Requires the **`audit.read`** permission (default on `operator`, `developer`, `org_admin`, and `super_admin`; excluded from `viewer`).

Displays the 50 most recent security and operational actions in your organization (`audit_logs`):
- User authentication (`auth.login`, `auth.register`)
- Authorization denials (`authorization.denied`, `authorization.permission_denied`, `authorization.email_verification_denied`)
- Account connections, rotations, and sync events
- Project edits, bindings, deployments, canary starts/promotions/rollbacks, proxy route/mapping edits, Git triggers, and alert webhooks

> **Secret Redaction:** `sanitizeAuditDetails` and `redactSecrets` automatically strip or mask sensitive keys matching `password`, `secret`, `token`, `apikey`, `jwt`, `authorization`, `cookie`, `credential`, and `private_key` before writing to D1.

---

## 3. Account Sync Failures (`Monitoring & Alerts → Account Sync Failures`)

Lists every Cloudflare account currently reporting `sync_status = 'error'` or `status IN ('error', 'expired')` along with the underlying API error or token expiry notice.

---

## 4. Deployment History & Export (`Delivery & Traffic → Deployment History`)

- Browse past **Deployment Batches** (`deployment_batches`) and individual **Deployment Jobs** (`deployments`).
- Filter jobs by status (`Queued`, `Validating`, `Running`, `Success`, `Failed`, `Cancelled`, `Retrying`), project, account, or batch.
- Export any batch report (`GET /api/deployments/batches/:batchId/export?format=csv|json`):
  - CSV exports include CSV formula-injection neutralization (prefixing leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'`).

---

## 5. Worker Proxy Request Logs (`Worker Proxy → Logs & Analytics`)

Stores safe request metadata (`worker_proxy_logs`, retained up to **5,000 most recent rows per organization**):
- `correlation_id` (unique UUID per request, returned in `X-Correlation-ID` response header)
- `public_hostname`, `http_method`, `request_path` (query values stripped/sanitized before logging)
- `upstream_hostname`, `response_status`, `latency_ms`, `error_category`, and redacted `error_message`
- Never stores request bodies, response bodies, cookies, `Authorization` headers, or API keys.

---

## 6. Security Login History (`Security & Identity`)

Displays your personal recent authentication events (`login_history`, retained per `AUTH_LOGIN_HISTORY_RETENTION_DAYS`, default `90` days), highlighting sign-ins from previously unseen IP addresses with a **New IP / Suspicious** warning notification.

---

## Related Documentation

- [Monitoring & Alerting](./monitoring.md)
- [Maintenance & Cleanup](../administration/maintenance.md)

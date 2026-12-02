# Monitoring, Live Tail & Incident Diagnostics

The **Monitoring & Logs** workspace (`MonitoringView`) unifies scheduled website health checks, automated incident tracking with deduplication and recovery, Cloudflare GraphQL Edge Analytics, authenticated browser Live Tail streams, unified operational logs, deterministic Error Doctor diagnostics, and alerting webhooks.

---

## 1. KPI Summary Strip

At the top of **Monitoring, Live Tail & Incidents**, ClareOS displays organization-wide deployment reliability indicators:
- **Deployment Success Rate**: Percentage of recorded deployments with status `Success`.
- **Queue Retry Attempts**: Total deployment attempts currently or historically recorded in `Retrying`.
- **Sync Errors**: Connected Cloudflare accounts currently in error or expired state.
- **Average Duration**: Mean upload/deployment latency (`avgDurationMs`) across completed runs.

---

## 2. Scheduled Website Health Monitoring (`Health Monitors` Tab)

Configure periodic HTTPS health checks per application (`GET/PUT /api/monitoring/monitors`, `PUT /api/sites-apps/:projectId/monitoring`, `POST /api/monitoring/monitors/run-scheduled`):

- **Safe Intervals & Bounded Execution**: Intervals range from `60` to `86400` seconds (default `300s`). Scheduled sweeps enforce atomic D1 anti-overlap locks (`lock_id`, `lock_until`), a per-organization fairness cap (`5`), and bounded batch sizes (`20` monitors per sweep).
- **SSRF & Redirect Validation**: Every probe validates hostname and DNS resolution against private, loopback, link-local, carrier-grade NAT, and metadata ranges, and revalidates every redirect hop (`maxRedirects: 3`) with a `6s` timeout and `64 KiB` response read cap.
- **Checks Performed**:
  - HTTP status range (`expectedStatusMin`–`expectedStatusMax`)
  - Optional case-sensitive response substring match (`expectedBodySubstring`)
  - Response latency threshold (`latencyDegradedMs`, default `3000ms`)
  - TLS certificate expiry and issuer inspection via `node:tls` when running in Node (marked `unverified` in runtimes without raw TLS sockets)
- **Distinct Monitoring States**:
  - `healthy`: Endpoint reachable, status & body checks passed, TLS healthy, latency within threshold.
  - `degraded`: Endpoint reachable, but latency exceeds threshold or TLS expires within 14 days.
  - `failed`: Endpoint returned unexpected HTTP status, missing body substring, or TLS invalid/expired.
  - `unavailable`: Probe transport or DNS lookup failed / timed out (distinguished from confirmed site outages and does not trigger false failure thresholds).
  - `not_yet_checked` / `not_configured`: Monitor not yet run or target URL missing.

---

## 3. Incidents & Alerting (`Incidents` & `Alerting Webhooks` Tabs)

Connect scheduled health results directly to deduplicated incident records (`monitoring_incidents` and `monitoring_incident_events`):

- **Threshold & Deduplication Policy**: Incidents open only after `failureThreshold` (`1–10`) consecutive confirmed failures with deterministic fingerprint deduplication (`app-health:<projectId>:<targetUrl>`).
- **Auto-Recovery**: When `recoveryThreshold` (`1–5`) consecutive healthy checks succeed, active incidents resolve automatically and record a recovery timeline event.
- **Operator Lifecycle**: Acknowledge (`acknowledged`), mark `investigating`, add timeline notes (`POST /api/monitoring/incidents/:id/notes`), or manually `resolved` via `PATCH /api/monitoring/incidents/:id`.
- **Honest Notification Delivery**: Dispatches configured `alert_webhooks` (`dispatchAlertEventsWithDedupe`) and optional email (`sendTransactionalEmail`). Delivery outcomes (`sent`, `failed`, `not_configured`, `skipped`) are recorded verbatim on each incident without fabricating delivery claims.
- **Subscribable Alert Events (`ALL_ALERT_EVENTS`)**:
  - `deployment.failed`, `worker.drift_detected`, `proxy.unhealthy`, `canary.auto_rollback`, `git.deploy_triggered`, `account.token_expiring`
  - `app.health_failed`, `app.health_degraded`, `app.health_recovered`, `incident.opened`, `incident.acknowledged`, `incident.resolved`

---

## 4. Edge Analytics & Authenticated Live Tail (`Edge Analytics & Live Tail` Tab)

Query Worker runtime metrics (`GET /api/observability/analytics`) and stream real-time Cloudflare Worker logs (`src/worker/routes/observability.ts`, `src/worker/services/live-tail-service.ts`):

- **Server-Side SSE Proxy (`GET /api/observability/tails/:id/stream`)**: ClareOS bridges Cloudflare's ephemeral `wss://` (`trace-v1`) tail socket server-side and streams normalized, secret-redacted (`redactSecrets`) log events to the browser over cookie-authenticated Server-Sent Events (`EventSource`). Cloudflare API tokens and WebSocket credentials are never stored in `localStorage`.
- **Operational Controls**: Enforces `monitoring.write` to start/close sessions, a concurrency cap of `3` active tail sessions per organization, duration caps (`60–1800s`), outcome filters (`all | ok | error`), in-browser pause/resume, level/text filtering, clear buffer, and bounded reconnect attempts (`<= 3`).

> **Verification Note:** GraphQL analytics and Live Tail streaming against Cloudflare require a live connected Cloudflare token with `Account Analytics: Read` and `Workers Tail: Edit` (`UNVERIFIED` against live Cloudflare in offline tests).

---

## 5. Unified Historical Logs (`Unified Logs` Tab)

Query `GET /api/monitoring/logs` across deployments, builds, proxy gateway logs, health checks, incident events, and (when the caller holds `audit.read`) workspace audit logs, filtered by source, severity, project, lookback window, and search text.

---

## 6. Error Doctor Diagnostics & Advisory AI

Inspect any incident (`GET /api/monitoring/incidents/:id/diagnose`) or Site & App (`GET /api/sites-apps/:projectId/diagnose`) in the **Error Doctor** drawer:

- **Deterministic Cross-Subsystem Analysis**: Always works without AI keys. Correlates recent health probes, deployment failures, domain diagnostics, active incidents, `security.manage`-gated security posture, and `audit.read`-gated audit events into timestamped evidence, clearly labeled Hypotheses, and deep recovery links.
- **Optional Advisory AI Explainer (`POST /api/monitoring/incidents/:id/ai-explain`)**: Requires `ai.use`, uses secret-redacted telemetry (`redactAiPayload`) with `@google/genai` (`gemini-4-hydrogen`), enforces `ai_usage_daily` quotas, and gracefully returns `{ available: false }` when `GEMINI_API_KEY` is unconfigured or AI features are disabled.

---

## Related Documentation

- [Tutorial: Set Up Monitoring & Webhooks](../tutorials/setup-monitoring.md)
- [Logs, Audit Trail & History](./logs.md)

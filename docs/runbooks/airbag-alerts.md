# Airbag + Surgery Alert Runbooks

Actionable triage steps for symptom-based alerts scraped from `/metrics` or `/_airbag/metrics`.

## 1. `HighBlockedRate` (page)
**Trigger:** `rate(airbag_blocked_requests_total[5m]) / clamp_min(rate(airbag_requests_total[5m]), 1) > 0.01` for 5m.
**Means:** Upstream API introduced a semantic drift (e.g., `100×` unit change, epoch precision jump, HTTP-200 error envelope) or an unallowlisted structural change.
**First check:**
1. Inspect `GET /api/shadow/report` (or `/_airbag/shadow-report` with Bearer token) for `blockedSignatures`.
2. Verify `X-Airbag-No-Retry: true` headers prevented duplicate mutations and review dead-letter records before replaying any failed writes.
3. Confirm upstream API changelog/incident status before modifying `airbag.policy.yaml`.
**Escalate to:** On-call backend owner for the affected partner integration.

## 2. `HighProxyOverheadP99` (ticket)
**Trigger:** `airbag_overhead_p99_ms > 10` for 10m (or `histogram_quantile(0.99, rate(airbag_proxy_overhead_ms_bucket[5m])) > 10`).
**Means:** Oversized JSON payloads, heavy structural drift thrashing, or CPU contention inside the proxy container.
**First check:**
1. Check `airbag_active_shims` and structured JSON logs (`event: "proxy_forward"`) for spike in payload size or rule churn.
2. Verify `airbag_llm_hot_path_calls_total == 0` (must always be zero).
3. Run `npm run bench` against a local replica to isolate host vs payload regression.
**Escalate to:** Platform / SRE team.

## 3. `AlertWebhookDeliveryFailed` (ticket)
**Trigger:** Structured log `event: "alert_webhook_failed"` emitted by `EscalationBot`.
**Means:** Outbound Slack/webhook endpoint failed DNS/SSRF check, timed out (>5s), or returned non-2xx.
**First check:**
1. Confirm `ALERT_WEBHOOK_URL` uses `https:` and resolves only to public IPs.
2. Inspect the `reason` field in structured logs (`event: "alert_webhook_failed"`).
3. Verify GitHub Issues or `/api/shadow/report` still captured the escalated drift.
**Escalate to:** Security / SRE team owning outbound alerting config.

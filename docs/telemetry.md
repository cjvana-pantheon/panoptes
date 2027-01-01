# OpenTelemetry activity

Connect an existing [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) to import structured application activity. Use a dedicated logs pipeline that emits only the required fields. This endpoint accepts a subset of [OTLP/HTTP JSON](https://opentelemetry.io/docs/specs/otlp/). Use your existing log store for general application logs, traces and metrics.

## Connect a checkout service

1. In **API tokens**, choose **Create token** and select **OpenTelemetry logs**. Use `shop.checkout` as the service name for the example. Create a separate short-lived token for every service.
2. Set `DESK_LOGS_URL` in the Collector environment to `http://127.0.0.1:58080/v1/logs` on a local desk. On a shared desk use `http://127.0.0.1:58081/v1/logs` through the [private connection](shared-access.md#connect-a-computer), adjusting the port to match the private listener. If that listener is off, ask the operator to enable it before creating a token. Supply the token through `DESK_LOGS_TOKEN` using your secret manager. The example assumes the Collector and the desk can reach the same loopback interface. In containers each network namespace has its own loopback.
3. Review [the example configuration](../examples/collector.yaml). Use a distribution with the [OTLP HTTP exporter](https://github.com/open-telemetry/opentelemetry-collector/blob/main/exporter/otlphttpexporter/README.md) and a dedicated receiver on loopback. The example sends compressed JSON batches to the desk.
4. Send the [sample record](../examples/checkout.otlp.json) to the example receiver. Use a current timestamp in nanoseconds since the Unix epoch for the last-day activity panel. Keep the UID stable when retrying the same event and use a fresh UID for a different event.

```sh
curl --fail-with-body --header 'Content-Type: application/json' \
  --data-binary @examples/checkout.otlp.json http://127.0.0.1:4318/v1/logs
```

A receiver can acknowledge a batch before its exporter delivers it. Check the Collector's delivery status and the desk. In **Integrations**, open the service to see its recent events. For older fixtures, open **Events** with the matching dates and the `otlp.shop.checkout` source. Duplicate submissions for the same service and UID do not add a second event. Revoking the token stops new delivery with that token.

## Required mapping

Use OTLP `resourceLogs[].scopeLogs[].logRecords[]`. Supply the named attributes with `value.stringValue`, once per key. The following are the only activity fields used.

| Field                             | Meaning                                                                                                                                                              |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resource attribute `service.name` | Exact token service, 1-95 lowercase ASCII letters, digits, dots, underscores or hyphens. Start with a letter or digit.                                               |
| `timeUnixNano`                    | Positive nanoseconds as a decimal string. An absent or zero timestamp falls back to `observedTimeUnixNano`. Stored to millisecond precision.                         |
| `log.record.uid`                  | A stable opaque event key. The desk stores its SHA-256 digest under a service-specific source.                                                                       |
| `activity.action`                 | An [accepted action](../packages/core/src/enums.ts) such as `export`. `eventName` can supply it or must agree if both are present. `risk_score_crossed` is reserved. |
| `activity.actor.kind`             | `user`, `api_key`, `share_link`, `anonymous`, `admin` or `system`                                                                                                    |
| `activity.outcome`                | `success`, `failure` or `denied`                                                                                                                                     |

Limit attributes to 128 per list. Use non-empty names and required string values of at most 256 characters with no surrounding whitespace. Avoid names of people, addresses, message bodies and other private fields in this pipeline. The desk discards unrelated attributes and bodies, but the Collector would still receive and forward them.

## Delivery behavior

Send JSON with `Content-Type: application/json` and bearer authentication. Gzip is optional. Keep the compressed and expanded bodies within 1 MiB and each batch within 1,000 records.

- HTTP 200 with an empty object acknowledges the batch. When only some records are accepted, inspect `partialSuccess.rejectedLogRecords` and correct the rejected records.
- HTTP 400 means the envelope or all submitted records failed validation. A mismatched service rejects the entire batch with 403. Check the token for 401 and service mapping or purpose for 403.
- Reduce the batch for 413. Check encoding and content type for 415. For 429 or temporary service errors, wait the number of seconds in `Retry-After`, then use bounded retries with the original UIDs.

## High-volume SIEM and eBPF kernel EDR intake

Alongside OTLP activity logs (`/v1/logs`), Panoptes exposes three dedicated streaming telemetry intake endpoints on standalone desks and the separated private client listener (`PANOPTES_ACCESS_CLIENT_PORT`; blocked on gateway public browser listeners). All three require a collector or `run`-scoped non-CI Bearer token (browser cookies and CI tokens are rejected with `401`/`403`), validate `Content-Type` and `Content-Encoding` (accepting native Node 24 `zstd` or `gzip` on ingest routes and rejecting stacked encodings), enforce strict pre- and post-decompression size ceilings plus a 16 MiB Zstd window ceiling (blocking decompression bombs with HTTP `413`), apply memory-bounded per-token LRU token-bucket rate limiting (`429` + `Retry-After`, capped at `2,048` active keys), and record every successfully committed batch in `audit_log` (failed intake attempts record a separate failure audit entry with actor and error metadata outside the rolled-back transaction, never retaining raw telemetry):

| Endpoint                 | Accepted `Content-Type` and `Content-Encoding`                                                            | Size/batch limits and token-bucket rate limit (per token)                                              | Purpose                                                                                                                                                                                        |
| ------------------------ | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /v1/siem/ingest`   | `application/json`, `application/x-ndjson`, `application/ndjson`, `text/plain`; optional `zstd` or `gzip` | `10 MiB` (compressed and expanded), `10,000` rows; token bucket: burst `120` req, refill `120 req/min` | Parses 10 zero-ReDoS formats (OCSF, CEF, Syslog, Cloud Audit, WAF/HTTP, K8s Audit, DNS Query, SCM Audit, Network Flow, Vault Audit) into daily UTC partitions, updates rollups, matches rules. |
| `POST /v1/edr/ingest`    | `application/json`, `application/x-ndjson`, `application/ndjson`; optional `zstd` or `gzip`               | `5 MiB` (compressed and expanded), `5,000` events; token bucket: burst `120` req, refill `120 req/min` | Normalizes Panoptes eBPF (12 tracepoints), Tetragon, Falco, `auditd`, and `osquery` events into daily UTC partitions, runs 22 kernel rules, links findings.                                    |
| `POST /v1/edr/heartbeat` | `application/json` (uncompressed `identity` only)                                                         | `64 KiB`; token bucket: burst `600` req, refill `600 req/min`                                          | Registers or updates an EDR sensor in `edr_sensors` with producer, host metadata, active eBPF programs, event counters, and health status.                                                     |

See [Behavioral ML, smart WAF mitigations, eBPF EDR, and partitioned SIEM](behavioral-edr-siem.md) and [OpenAPI 3.1.0](openapi.json) for full request/response schemas, daily UTC partition lifecycle, and opt-in `compose.edr.yaml` / Helm deployment guides.

## Outbound SIEM and security event export

In addition to inbound OpenTelemetry activity intake, the worker notification layer (`apps/worker/src/notifications/siem.ts`) provides strictly sanitized outbound SIEM formatters and an SSRF-hardened HTTPS transport (`ssrf.ts`) for forwarding findings, alerts, and cases to external security lakes and SIEM platforms:

| Format                                                                       | Standard and target compatibility                                                                                                                                                                      | Sanitization and wire guarantees                                                                                                                                             |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **OCSF 1.3.0** (`formatOcsfSecurityFinding`)                                 | Security Finding (`class_uid: 2001`, `category_uid: 2`, `type_uid: 200101` create / `200103` close) compatible with Amazon Security Lake, Splunk, Datadog, Elastic, Chronicle, and Microsoft Sentinel. | Scrubs credentials, API tokens, PEM blocks, and DSNs; omits raw prompt text; validates `finding_info.src_url` as HTTPS-only.                                                 |
| **ArcSight CEF** (`formatCefEvent`)                                          | `CEF:0\|Panoptes\|Panoptes\|1.0.0\|...` with severity scale `1/3/5/8/10`.                                                                                                                              | Escapes `\` and `\|` in header fields, escapes `\`, `=`, and newlines in extension values, and strips control characters to prevent log injection.                           |
| **RFC 5424 Syslog** (`formatSyslogRfc5424`)                                  | Single-line RFC 5424 message with `[panoptes@32473 ...]` structured data and configurable facility (default `10`).                                                                                     | Strips all CR, LF, NUL, and C0/C1 control characters and escapes `\`, `"`, and `]` inside `SD-PARAM` values per RFC 5424 Section 6.3.3.                                      |
| **Splunk HEC / SIEM HTTP** (`buildSplunkHecPayload`, `sendSiemNotification`) | Splunk HTTP Event Collector JSON envelopes wrapping OCSF (default), CEF, or Syslog, plus `Splunk`, `Bearer`, or timestamped HMAC-SHA256 authentication.                                                | Enforces HTTPS-only port 443, host allowlists (`PANOPTES_SINK_WEBHOOK_HOSTS`), IPv4/IPv6 private/loopback/metadata blocklists, DNS socket pinning, and 3xx redirect refusal. |

See [Inbox and team delivery](inbox.md) for alert routing, HMAC-SHA256 webhook verification, flapping suppression, and per-sink circuit breaking.

Other [provider feeds](providers.md) work independently of this pipeline.

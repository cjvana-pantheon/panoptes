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
- Reduce the batch for 413. Check encoding and content type for 415. For 429 or temporary service errors, use bounded retries with the original UIDs.

Other [provider feeds](providers.md) work independently of this pipeline.

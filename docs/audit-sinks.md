# Sending the audit log to a collector

The gateway writes one audit record for everything it does: every credential fetched or refused, every console and API change, approvals, revocations, startup and shutdown. Besides the audit file (or stdout), it can forward each record, as it is written, to a log collector or SIEM. This is how you keep an audit trail somewhere an attacker or a lost pod cannot erase.

The **audit file stays the record**, with its hash chain. A sink is a best-effort copy of the same JSON lines, hash and all, so a collector can check the chain too. A sink never slows or fails a request.

```yaml
audit_sinks:
  # an HTTPS collector: newline-delimited JSON (or a JSON array), the token sent in a header
  - type: webhook
    url: https://siem.example.com/ingest/ccgateway
    header: Authorization          # default
    prefix: "Bearer "              # text before the token
    token_env: SIEM_TOKEN          # the NAME of an environment variable (or token_file: /path)
    format: jsonl                  # or json_array
    # ca_file: /etc/ssl/siem-ca.pem   # if the collector uses a private CA

  # syslog (RFC 5424), over TLS by default
  - type: syslog
    address: syslog.example.com:6514
    network: tcp+tls               # or tcp, udp (both send the audit log unencrypted: only on a network you trust)
    facility: local0               # default
    app_name: ccgateway            # default
    # ca_file: /etc/ssl/syslog-ca.pem
```

Common to both: `queue` (records held while the collector is slow or down, default 10,000), `batch_size` (default 100) and `flush_interval` (the longest a record waits for a batch to fill, default 5s). Several sinks can be listed. A change needs a restart; the gateway logs `forwarding the audit log to N collector(s)` at startup.

## What the collector receives

- **Webhook:** each record is the same JSON line as in the audit file. `jsonl` posts `application/x-ndjson` (one record per line); `json_array` posts `application/json`. Records are batched. The token is read for every delivery, so rotating it needs no restart. The URL must be https (http only for localhost), cannot carry credentials, and redirects are not followed, so the token never goes anywhere you did not configure.
- **Syslog:** an RFC 5424 message whose text is the JSON record, with the record's `kind` as the message id. The severity is informational for `ok` and `approved`, error for `error`, and warning for everything else (denied, limited, throttled, approval required). Over TCP, messages use octet counting (RFC 6587) so a record is never split; over UDP each is one datagram.

Records never contain a credential. They can contain names, callers, the verified actor, the request and trace IDs and what a client asserted about itself, so treat the collector as sensitive.

## When the collector is down

The gateway keeps serving. Records wait in the queue; delivery is retried with a growing delay (up to 30 seconds); a batch that still fails after several tries is dropped, and a collector that rejects the records (for example a wrong token or URL) is not retried at all. When the queue is full the newest records are dropped. Every drop is counted in `ccgateway_audit_sink_events_total{sink,result="dropped"}` (and deliveries as `result="sent"`), the backlog is `ccgateway_audit_sink_queue{sink}`, and the gateway logs a warning at most once a minute. At shutdown it delivers what is queued, including the shutdown record, for up to five seconds.

Alert on a rising `dropped` count. The audit file is the complete record: if records were dropped, recover them from it.

## Limits to know

- **Syslog over TCP gives no acknowledgement.** Records written just before a collector connection drops can be lost without the gateway knowing. UDP is lossier still. If you need to know that a record arrived, use the webhook sink (it checks the HTTP response) and compare with the audit file.
- **Each gateway process keeps its own hash chain** (in a fleet, one per replica). Records carry `prev` and `hash`, so a collector can rebuild each chain by following them, but nothing in a record names the instance. `ccgateway -verify-audit` checks a file of one process's records.
- Not tested against a real SIEM. The examples below come from vendors' public documentation and may need adjusting (a channel parameter, a different path); say what you find.

| Collector | Settings to try |
|---|---|
| Datadog log intake | `url: https://http-intake.logs.datadoghq.com/api/v2/logs`, `header: DD-API-KEY`, `token_env: DD_API_KEY`, `format: json_array` |
| Splunk HEC (raw endpoint) | `url: https://splunk.example.com:8088/services/collector/raw?channel=<a GUID you choose>`, `header: Authorization`, `prefix: "Splunk "`, `token_env: SPLUNK_HEC_TOKEN` |
| Vector, Fluent Bit, Logstash, an OpenTelemetry Collector | their HTTP or syslog input, on a private address you control |

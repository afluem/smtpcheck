---
title: JSON report
weight: 2
description: Fields, null semantics, compatibility rules and jq recipes for the smtpcheck JSON report.
---

`smtpcheck --json` and `json.Marshal(report)` produce the same object. The
schema is [`schema/report/v1.json`](https://raw.githubusercontent.com/ehloguild/smtpcheck/main/schema/report/v1.json);
a test checks every emitted field against it.

## Compatibility

- `schema_version` is `1`. New fields can appear without a version change.
  A field is removed or changes meaning only with a new `schema_version`.
- Consumers should ignore fields they do not know.
- `smtpcheck_version` is the module version that produced the report.
- Finding codes and failure kinds are stable; new ones can be added. The
  schema types them as strings and lists the current ones as `examples`,
  so a report with a newer code still validates. Ignore a finding code you
  do not know, and treat a failure kind you do not know as a failure. See
  [findings](../findings) and [failure kinds](../failures).

## Null, empty and absent

Each state has exactly one representation:

| State | JSON |
|---|---|
| Stage not attempted | missing from `stages`; its typed field (`greeting`, `tls`, ...) is `null` |
| Stage attempted and failed | in `stages` with `error`; `failure` points to it |
| Stage rejected but the session continued (EHLO then HELO, STARTTLS 454) | in `stages` with `error`; `failure` is `null` |
| Extensions unknown | `extensions` is `null` |
| No extensions advertised | `extensions.list` is `[]` (`source` is `HELO` after a HELO fallback) |
| No TLS session | `tls` is `null` |
| Encrypted but not authenticated | `tls.authenticated` is `false`; `trusted` and `hostname_matches` say which check failed |

## Top-level fields

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | `1` |
| `smtpcheck_version` | string | version that produced the report |
| `target` | string | `host:port` as given |
| `mode` | string | `starttls`, `implicit` or `none` |
| `addresses` | array | resolved IPs, in the order tried |
| `remote_address` | string | `ip:port` of the session; empty without a connection |
| `start`, `duration_ms` | string, number | RFC 3339 start time and total duration |
| `stages` | array | `name`, `address` (connect), `command`, `reply`, `duration_ms`, `error` |
| `greeting` | object or null | `code`, `enhanced_code`, `lines` |
| `extensions`, `extensions_after_tls` | object or null | `source` and `list` of `{keyword, params}` |
| `tls` | object or null | `version`, `cipher_suite`, `server_name`, `identity`, `authenticated`, `trusted`, `trust_error`, `hostname_matches`, `hostname_error`, `certificates` |
| `findings` | array | `code`, `stage`, `message`, `doc_url` |
| `failure` | object or null | `stage`, `kind`, `error`, `hint`, `doc_url` |

Certificates are listed leaf first. Each carries `subject`, `issuer`,
`serial_number`, `not_before`, `not_after`, `dns_names`, `ip_addresses`,
`is_ca`, `public_key_algorithm`, `signature_algorithm`, `sha256` and `der`
(base64).

## Recipes

```bash
smtpcheck mx.example.com:25 --json | jq -r '.failure // empty | "\(.stage) \(.kind): \(.hint)"'
smtpcheck smtp.example.com:587 --json | jq '.tls.authenticated'
smtpcheck smtp.example.com:587 --json | jq -r '.tls.certificates[0].not_after'
smtpcheck smtp.example.com:587 --json | jq -r '.findings[].code'
smtpcheck smtp.example.com:587 --json | jq '[.stages[] | {(.name): .duration_ms}] | add'
smtpcheck smtp.example.com:587 --json | jq -r '(.extensions_after_tls // .extensions).list[].keyword'
```

For invalid input, exit status is 2 and stdout holds
`{"error": {"code": "invalid_target" | "invalid_config" | "usage", "message": "..."}}`.

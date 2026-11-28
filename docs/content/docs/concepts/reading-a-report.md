---
title: Reading a report
weight: 2
description: How to tell unknown, absent, failed and not attempted apart in a smtpcheck report.
---

A report never claims more than was observed. Each state has exactly one
representation, so "the server does not support X" and "the probe never got
far enough to know" cannot be confused.

| State | Go | JSON |
|---|---|---|
| Stage not attempted | absent from `Stages`; typed field nil | absent from `stages`; field `null` |
| Stage failed and ended the session | in `Stages` with `Err`; `Failure` points to it | in `stages` with `error`; `failure` set |
| Stage rejected, session continued | in `Stages` with `Err`; `Failure` nil | in `stages` with `error`; `failure` null |
| Extensions unknown | `Extensions == nil` | `extensions: null` |
| No extensions advertised | `len(Extensions.List) == 0` | `extensions.list: []` |
| No TLS session | `TLS == nil` | `tls: null` |
| Encrypted, not authenticated | `TLS != nil && !TLS.Authenticated()` | `tls.authenticated: false` |

## Read in this order

{{% steps %}}

### Did the session complete?

`failure` is null when every planned stage ran through QUIT. Otherwise it
holds the `stage` that stopped the session, the `kind` of error, the
underlying `error` text, a `hint` with what to check next, and a `doc_url`.
Everything before that stage is still valid evidence.

### Was it encrypted and authenticated?

`tls` is null when no handshake completed. When it is present,
`authenticated` is true only if `trusted` and `hostname_matches` are both
true; `trust_error` and `hostname_error` say why not.

### What should I look at?

`findings` are observations with stable codes and no severity. Whether
`starttls_not_advertised` is a problem depends on whether the endpoint is an
MX on port 25 or a submission server on 587. Each code has a page in the
[findings reference](../../reference/findings).

### What does the server support?

Prefer `extensions_after_tls` when present: RFC 3207 requires clients to
discard what was learned before TLS. In Go, `report.Supports("PIPELINING")`
does this for you.

{{% /steps %}}

## Errors versus failures

`Probe` returns an `error` only for problems on the caller's side: an invalid
target or configuration (`ErrInvalidTarget`, `ErrInvalidConfig`, report nil),
or a context that was canceled (partial report). Everything the server does,
including not answering in time, is in the report, and the error is nil.

To turn a failed session into an `error`, return `report.Err()`, never
`report.Failure` directly: a nil `*Failure` stored in an `error` is not a nil
error.

{{< callout type="warning" >}}
A successful probe means the endpoint speaks SMTP the way the report shows. It
does not mean mail sent through it will be delivered or reach an inbox.
{{< /callout >}}

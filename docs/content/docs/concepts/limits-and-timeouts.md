---
title: Limits and timeouts
weight: 3
description: What smtpcheck bounds when a server is slow or hostile, and what remains the caller's responsibility.
---

smtpcheck treats every byte a server sends as untrusted.

## Limits

| Limit | Value | When exceeded |
|---|---|---|
| Reply line | 4096 bytes | `failure.kind: limit` |
| Lines per reply | 128 | `failure.kind: limit` |
| Reply bytes per session | 64 KiB | `failure.kind: limit` |
| RFC 5321 reply line | 512 bytes | `reply_line_too_long` finding; the session continues |

## One deadline

A single deadline covers the whole probe, from DNS to QUIT: 30 seconds by
default, set with `Prober.Timeout` (CLI `--timeout`). Its expiry is reported
as `failure.kind: timeout` and is not an error.

> [!NOTE]
> A timeout means no answer arrived in time. It does not mean the server is
> down: a firewall may drop the traffic, and many networks and cloud providers
> block outbound port 25.

When a name resolves to several addresses, they are tried in order and the
session runs on the first that accepts the connection. While more than one
remains, each attempt gets an equal share of the remaining time (at least 2
seconds), so an IPv6 address that drops packets cannot use up the whole
budget before IPv4 is tried. An address that failed before is visible as a
`connect` stage with its error, but the probe does not fail because of it,
and the addresses after the one that connected are not probed. To check
every host behind a name, probe each address as `[2001:db8::25]:25` or
`192.0.2.25:25` with `ServerName` (CLI `--servername`) set to the name.

Cancelling the caller's context stops the probe within milliseconds. The
report keeps the partial evidence, `failure.kind` is `canceled`, and `Probe`
also returns the context's error.

## What the probe sends

EHLO or HELO, STARTTLS and QUIT. No MAIL, RCPT, AUTH, VRFY or EXPN. Apart from
resolving the target, it makes no other network requests, retries nothing and
follows no server-supplied destination. `HelloName`, `ServerName` and the
target are validated, so they cannot inject SMTP commands.

Bytes that arrive after the server's STARTTLS reply and before the handshake
are discarded and reported as `data_after_starttls_reply`.

## Left to you

- Which targets may be probed. A service that accepts targets from users needs
  an address policy; see [Probe user-supplied targets safely](../../guides/safe-probing).
- Rate and concurrency limits across many probes. The MCP server is the
  exception: it runs at most 4 probes at once and one per target.
- Redaction of banners, addresses and certificate subjects in stored reports.
  Reports never contain credentials, because none are sent.

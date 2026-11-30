---
title: How a probe works
weight: 1
description: The SMTP session smtpcheck runs, stage by stage, and how it chooses a TLS mode.
---

A probe is one SMTP session that stops before any mail would be sent. Each
step is a **stage**, recorded in order with its command, reply, duration and
error.

```text
resolve --> connect --> greeting --> ehlo --> starttls --> tls --> ehlo_tls --> quit
               |                      |
               |                      +-- 5xx --> helo   (no extensions)
               +-- implicit TLS: tls before greeting
```

| Stage | Sends | Expects | Notes |
|---|---|---|---|
| `resolve` | DNS query | A or AAAA records | Skipped for an IP target |
| `connect` | TCP SYN | connection | One stage per address tried |
| `tls` | ClientHello | handshake | Before the greeting with implicit TLS, after `starttls` otherwise |
| `greeting` | nothing | `220` | |
| `ehlo` | `EHLO <name>` | `250` | A 5xx reply falls back to `helo` |
| `helo` | `HELO <name>` | `250` | Only after a 5xx EHLO reply |
| `starttls` | `STARTTLS` | `220` | Only when advertised and the mode is STARTTLS |
| `ehlo_tls` | `EHLO <name>` | `250` | RFC 3207 requires discarding what was learned before TLS |
| `quit` | `QUIT` | any `2xx` | Also sent after a rejection, except 421; a TLS session then sends close_notify |

## TLS modes

| Mode | Behavior |
|---|---|
| `auto` (default) | `implicit` on port 465, `starttls` on every other port |
| `starttls` | Upgrade if STARTTLS is advertised; otherwise stay in plaintext and record `starttls_not_advertised` |
| `implicit` | Negotiate TLS immediately after connecting (RFC 8314) |
| `none` | Never negotiate TLS, even when it is offered |

The port 465 rule follows RFC 8314, which assigns that port to implicit TLS.
The chosen mode is recorded as `mode` in the report. smtpcheck never tries TLS
first and falls back to plaintext: that would send bytes the server did not
ask for and make the result depend on timing.

There is no "required STARTTLS" mode. The probe never sends mail, so requiring
TLS would not change what it observes. Requiring TLS is a policy you apply to
the report: `report.TLS == nil`, or `!report.TLS.Authenticated()`.

## How the certificate is checked

The handshake accepts any certificate so the probe can describe it. After the
handshake, three independent checks run:

1. **Trust**: the chain is verified against the system roots or
   `Prober.RootCAs`, ignoring the hostname. Result: `tls.trusted`.
2. **Hostname**: the leaf is checked against the target host or
   `Prober.ServerName`. Result: `tls.hostname_matches`.
3. **Validity**: each certificate's `NotBefore` and `NotAfter` are compared
   with the handshake time. Result: `certificate_expired` and
   `certificate_not_yet_valid` findings.

Go's own verifier reports only the first failure: an expired certificate with
the wrong name would report only "expired". Running the checks separately
reports both.

> [!WARNING]
> With the system roots, macOS and Windows verify through the operating system,
> which may fetch missing intermediates over the network, and results can differ
> by platform. Set `RootCAs` (CLI `--cafile`) to verify in pure Go with no network access.

## The EHLO name

EHLO sends the address literal of the local end of the connection, such as
`[192.0.2.10]` or `[IPv6:2001:db8::10]`, as RFC 5321 section 4.1.4 allows
for a host without a meaningful name. HELO, sent only after a 5xx EHLO
reply, carries the same literal, although the HELO grammar allows only a
domain; most servers accept it, and a strict one answers 501. Set
`Prober.HelloName` (CLI `--helo`) to send a domain with both. A domain
there is letters, digits and hyphens; an underscore is rejected.

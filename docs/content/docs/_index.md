---
title: Introduction
weight: 1
description: What smtpcheck is, who it is for, and what it deliberately does not do.
---

smtpcheck connects to one SMTP server, walks through the session up to the
point where mail would be sent, and stops. It reports what it saw as
structured evidence: every stage with its reply and duration, the extensions
the server advertised before and after TLS, the TLS version and certificate
chain, and, when something fails, where and why.

It is a Go library first. The `smtpcheck` command is a thin layer over the
same API, and both produce the same [JSON report](reference/json-report).

## Who it is for

- Engineers running sending platforms, relays and mailbox providers who need
  to know what an endpoint does, not what a client library assumes.
- Platform and SRE teams writing health checks and CI gates for SMTP.
- Anyone debugging "why is mail not sending" from an app, a CI runner or a
  laptop.
- AI coding agents, through a [skill and a JSON contract](guides/ai-agents).

## What a probe answers

| Question | Where the answer is |
|---|---|
| Is the endpoint reachable, and on which address? | `stages[connect]`, `remote_address` |
| How does it respond to each command? | `stages[].reply` |
| Which extensions does it advertise, before and after TLS? | `extensions`, `extensions_after_tls` |
| Does it support STARTTLS, and does the upgrade succeed? | `stages[starttls]`, `tls` |
| What certificate does it present, is it trusted, does it match? | `tls.certificates`, `tls.trusted`, `tls.hostname_matches` |
| How long did each stage take? | `stages[].duration_ms` |
| Where did the session stop, and why? | `failure.stage`, `failure.kind`, `failure.hint` |

## What it does not do

{{< callout type="info" >}}
smtpcheck never sends mail. It sends EHLO, HELO, STARTTLS and QUIT, and nothing else.
{{< /callout >}}

It does not authenticate, enumerate recipients, test for open relays, look up
MX records, evaluate SPF, DKIM, DMARC, MTA-STS or DANE, or score
deliverability. A clean report shows how an endpoint speaks SMTP; it says
nothing about whether mail sent through it will reach an inbox.

{{< cards >}}
  {{< card link="quickstart" title="Quickstart" icon="lightning-bolt" subtitle="Your first probe in under a minute." >}}
  {{< card link="concepts/how-a-probe-works" title="How a probe works" icon="academic-cap" subtitle="The session, stage by stage." >}}
{{< /cards >}}

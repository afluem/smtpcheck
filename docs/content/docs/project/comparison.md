---
title: Comparison
weight: 2
description: How smtpcheck relates to swaks, openssl s_client, Blackbox Exporter, check_smtp and zgrab2.
---

Each of these tools is good at what it was built for. smtpcheck exists for one
narrower job: returning a single SMTP session as typed, structured evidence.

| Tool | Built for | What smtpcheck adds |
|---|---|---|
| [swaks](https://github.com/jetmore/swaks) | Sending test mail with full control, human-readable transcripts | Structured output, separate extensions before and after TLS, per-stage timings, a Go API |
| `openssl s_client -starttls smtp` | Inspecting a TLS handshake by hand | The SMTP side: greeting, extensions on both sides of TLS, EHLO after STARTTLS |
| [Blackbox Exporter](https://github.com/prometheus/blackbox_exporter) | Prometheus probes with send/expect regexes | Parsed replies and extensions, TLS evidence even when verification fails, findings |
| [check_smtp](https://www.monitoring-plugins.org/) | Nagios-style pass/fail checks | Per-stage evidence, chain and hostname verification, JSON |
| [zgrab2](https://github.com/zmap/zgrab2) | Internet-wide scanning | EHLO after STARTTLS, parsed extensions, per-stage timings, an embeddable library |
| [go-smtp](https://github.com/emersion/go-smtp) | Sending and receiving mail in Go | Diagnostics: the greeting, raw replies, extension lists, timings, partial results |

Use swaks when you need to send a test message. Use `openssl s_client` when
you need to inspect cipher negotiation interactively. Use smtpcheck when you
need to know, programmatically and repeatably, what an SMTP endpoint does up
to the point of sending.

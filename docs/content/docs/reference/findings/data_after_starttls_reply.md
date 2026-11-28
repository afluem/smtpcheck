---
title: data_after_starttls_reply
linkTitle: "Data after the STARTTLS reply"
description: "Data after the STARTTLS reply. Bytes arrived after the server's 220 reply to STARTTLS and before the TLS handshake. The probe discarded them. Anything sent at that point is outside TLS, which is the STARTTLS response-injection pattern (USENIX Security 2021, nostarttls.secvuln.info)."
weight: 3
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Data after the STARTTLS reply.** Reported at stage `starttls`.

## What it means

Bytes arrived after the server's 220 reply to STARTTLS and before the TLS handshake. The probe discarded them. Anything sent at that point is outside TLS, which is the STARTTLS response-injection pattern (USENIX Security 2021, nostarttls.secvuln.info).

## What to check

Probe again from another network. If it repeats, check for a proxy or middlebox in the path and for MTA software that answers pipelined commands before the handshake.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on data_after_starttls_reply
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingDataAfterSTARTTLSReply {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "data_after_starttls_reply")'
```
{{< /tab >}}
{{< /tabs >}}

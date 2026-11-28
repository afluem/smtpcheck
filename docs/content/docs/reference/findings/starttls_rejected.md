---
title: starttls_rejected
linkTitle: "STARTTLS rejected"
description: "STARTTLS rejected. The server advertised STARTTLS and then answered the command with a 4xx or 5xx reply. The session continued in plaintext."
weight: 2
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**STARTTLS rejected.** Reported at stage `starttls`.

## What it means

The server advertised STARTTLS and then answered the command with a 4xx or 5xx reply. The session continued in plaintext.

## What to check

A 454 reply usually means the server could not load its certificate or key. Check the MTA logs at the probe time.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on starttls_rejected
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingSTARTTLSRejected {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "starttls_rejected")'
```
{{< /tab >}}
{{< /tabs >}}

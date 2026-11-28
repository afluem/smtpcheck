---
title: starttls_not_advertised
linkTitle: "STARTTLS not advertised"
description: "STARTTLS not advertised. The probe ran in STARTTLS mode and the EHLO (or HELO) reply did not list STARTTLS, so the whole session stayed in plaintext."
weight: 1
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**STARTTLS not advertised.** Reported at stage `ehlo`.

## What it means

The probe ran in STARTTLS mode and the EHLO (or HELO) reply did not list STARTTLS, so the whole session stayed in plaintext.

## What to check

On a submission port (587) this usually means TLS is disabled or offered only on 465. On an MX (25) it means mail to this host travels unencrypted unless the sender requires otherwise. Check the server's TLS configuration and whether a middlebox strips STARTTLS from EHLO replies.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on starttls_not_advertised
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingSTARTTLSNotAdvertised {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "starttls_not_advertised")'
```
{{< /tab >}}
{{< /tabs >}}

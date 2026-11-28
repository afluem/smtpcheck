---
title: helo_fallback_used
linkTitle: "HELO fallback used"
description: "HELO fallback used. The server rejected EHLO with a 5xx reply and accepted HELO, so it advertised no extensions. Extensions is an empty list with Source \"HELO\"."
weight: 10
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**HELO fallback used.** Reported at stage `helo`.

## What it means

The server rejected EHLO with a 5xx reply and accepted HELO, so it advertised no extensions. Extensions is an empty list with Source "HELO".

## What to check

The server does not speak ESMTP, or a filter in front of it rejects EHLO. Without ESMTP there is no STARTTLS.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on helo_fallback_used
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingHELOFallbackUsed {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "helo_fallback_used")'
```
{{< /tab >}}
{{< /tabs >}}

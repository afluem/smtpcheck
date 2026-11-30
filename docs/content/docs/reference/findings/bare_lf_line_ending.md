---
title: bare_lf_line_ending
linkTitle: "Bare LF line ending"
description: "Bare LF line ending. A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8). The probe still read it as the end of the line, which RFC 5321 does not allow; the finding records the deviation. The finding's stage says where."
weight: 12
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Bare LF line ending.** Reported at any stage; the finding's `stage` says which.

## What it means

A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8). The probe still read it as the end of the line, which RFC 5321 does not allow; the finding records the deviation. The finding's stage says where.

## What to check

Usually a proxy or a hand-written SMTP responder. Strict clients may reject the reply.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on bare_lf_line_ending
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingBareLFLineEnding {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "bare_lf_line_ending")'
```
{{< /tab >}}
{{< /tabs >}}

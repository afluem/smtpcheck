---
title: reply_line_too_long
linkTitle: "Reply line too long"
description: "Reply line too long. A reply line was longer than the 512 bytes RFC 5321 section 4.5.3.1.5 allows, but within the probe's 4096-byte limit. The finding's stage says where."
weight: 11
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Reply line too long.** Reported at any stage; the finding's `stage` says which.

## What it means

A reply line was longer than the 512 bytes RFC 5321 section 4.5.3.1.5 allows, but within the probe's 4096-byte limit. The finding's stage says where.

## What to check

Strict clients may reject the reply. Shorten the banner or EHLO response text.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on reply_line_too_long
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingReplyLineTooLong {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "reply_line_too_long")'
```
{{< /tab >}}
{{< /tabs >}}

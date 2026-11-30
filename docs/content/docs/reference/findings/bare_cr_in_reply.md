---
title: bare_cr_in_reply
linkTitle: "Bare CR in a reply"
description: "Bare CR in a reply. A reply line contained a CR that is not followed by LF. RFC 5321 section 2.3.8 allows CR only as part of CRLF. The probe kept the CR in the reply text. The finding's stage says where."
weight: 13
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Bare CR in a reply.** Reported at any stage; the finding's `stage` says which.

## What it means

A reply line contained a CR that is not followed by LF. RFC 5321 section 2.3.8 allows CR only as part of CRLF. The probe kept the CR in the reply text. The finding's stage says where.

## What to check

Usually a hand-written responder or a proxy that rewrites line endings. A client that treats a bare CR as a line end reads a different reply than one that does not, which is the basis of SMTP smuggling.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on bare_cr_in_reply
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingBareCRInReply {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "bare_cr_in_reply")'
```
{{< /tab >}}
{{< /tabs >}}

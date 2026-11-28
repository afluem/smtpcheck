---
title: certificate_not_yet_valid
linkTitle: "Certificate not yet valid"
description: "Certificate not yet valid. A certificate presented by the server was before its NotBefore time at the handshake."
weight: 7
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Certificate not yet valid.** Reported at stage `tls`.

## What it means

A certificate presented by the server was before its NotBefore time at the handshake.

## What to check

Check the clock on the probing host and on the server, then the certificate's validity dates.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on certificate_not_yet_valid
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingCertificateNotYetValid {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "certificate_not_yet_valid")'
```
{{< /tab >}}
{{< /tabs >}}

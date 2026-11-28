---
title: certificate_expired
linkTitle: "Certificate expired"
description: "Certificate expired. A certificate presented by the server was past its NotAfter time at the handshake. The message names the certificate and how long ago it expired."
weight: 6
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Certificate expired.** Reported at stage `tls`.

## What it means

A certificate presented by the server was past its NotAfter time at the handshake. The message names the certificate and how long ago it expired.

## What to check

Renew the certificate and reload the MTA; a renewed file that was never reloaded is a common cause.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on certificate_expired
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingCertificateExpired {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "certificate_expired")'
```
{{< /tab >}}
{{< /tabs >}}

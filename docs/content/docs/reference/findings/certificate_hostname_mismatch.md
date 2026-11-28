---
title: certificate_hostname_mismatch
linkTitle: "Certificate hostname mismatch"
description: "Certificate hostname mismatch. The leaf certificate is not valid for the identity the probe checked: the target host, or Prober.ServerName (--servername)."
weight: 8
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Certificate hostname mismatch.** Reported at stage `tls`.

## What it means

The leaf certificate is not valid for the identity the probe checked: the target host, or Prober.ServerName (--servername).

## What to check

When probing by IP address or through an alias, set the expected name with ServerName. Otherwise add the name to the certificate's subject alternative names.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on certificate_hostname_mismatch
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingCertificateHostnameMismatch {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "certificate_hostname_mismatch")'
```
{{< /tab >}}
{{< /tabs >}}

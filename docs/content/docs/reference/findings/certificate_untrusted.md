---
title: certificate_untrusted
linkTitle: "Certificate untrusted"
description: "Certificate untrusted. The certificate chain did not verify against the configured roots (Prober.RootCAs, or the system roots). The session was still encrypted."
weight: 5
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Certificate untrusted.** Reported at stage `tls`.

## What it means

The certificate chain did not verify against the configured roots (Prober.RootCAs, or the system roots). The session was still encrypted.

## What to check

Check that the server sends its intermediate certificates and that the issuer is a public CA, or pass the private CA with RootCAs (--cafile). Opportunistic MX-to-MX delivery often still works with untrusted certificates; submission clients usually refuse them.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on certificate_untrusted
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingCertificateUntrusted {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "certificate_untrusted")'
```
{{< /tab >}}
{{< /tabs >}}

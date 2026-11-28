---
title: tls_version_deprecated
linkTitle: "Deprecated TLS version"
description: "Deprecated TLS version. The server negotiated TLS 1.0 or 1.1 although the probe offered up to TLS 1.3. RFC 8996 deprecates both versions."
weight: 9
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Deprecated TLS version.** Reported at stage `tls`.

## What it means

The server negotiated TLS 1.0 or 1.1 although the probe offered up to TLS 1.3. RFC 8996 deprecates both versions.

## What to check

Enable TLS 1.2 and 1.3 in the MTA's TLS settings.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on tls_version_deprecated
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingTLSVersionDeprecated {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "tls_version_deprecated")'
```
{{< /tab >}}
{{< /tabs >}}

---
title: starttls_advertised_after_tls
linkTitle: "STARTTLS advertised after TLS"
description: "STARTTLS advertised after TLS. The EHLO reply sent over TLS listed STARTTLS again. RFC 3207 section 4.2 says a server must not return STARTTLS after the TLS handshake."
weight: 14
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**STARTTLS advertised after TLS.** Reported at stage `ehlo_tls`.

## What it means

The EHLO reply sent over TLS listed STARTTLS again. RFC 3207 section 4.2 says a server must not return STARTTLS after the TLS handshake.

## What to check

Usually a TLS-terminating front end that forwards EHLO to a back end which still offers STARTTLS. A client that issues STARTTLS again gets an error, or a second handshake inside the first.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on starttls_advertised_after_tls
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingSTARTTLSAdvertisedAfterTLS {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "starttls_advertised_after_tls")'
```
{{< /tab >}}
{{< /tabs >}}

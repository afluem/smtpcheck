---
title: tls
linkTitle: "tls"
description: "The TLS handshake failed for a reason other than a timeout or a closed connection."
weight: 10
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The TLS handshake failed for a reason other than a timeout or a closed connection.

## What to check

Under implicit TLS, the port may expect plaintext with STARTTLS. Otherwise compare protocol versions and cipher suites with openssl s_client.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureTLS {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "tls")'
```
{{< /tab >}}
{{< /tabs >}}

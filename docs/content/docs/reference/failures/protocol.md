---
title: protocol
linkTitle: "protocol"
description: "The server sent something that is not valid SMTP at that point."
weight: 8
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The server sent something that is not valid SMTP at that point.

## What to check

At the greeting, the port may run another protocol (HTTP, SSH) or expect implicit TLS.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureProtocol {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "protocol")'
```
{{< /tab >}}
{{< /tabs >}}

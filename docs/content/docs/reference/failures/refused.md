---
title: refused
linkTitle: "refused"
description: "The remote host refused the TCP connection."
weight: 2
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The remote host refused the TCP connection.

## What to check

Nothing listens on that port, or a firewall actively rejects it. Check the port and the service.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureRefused {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "refused")'
```
{{< /tab >}}
{{< /tabs >}}

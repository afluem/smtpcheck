---
title: timeout
linkTitle: "timeout"
description: "No answer arrived within the probe's Timeout. It does not mean the server is down."
weight: 4
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

No answer arrived within the probe's Timeout. It does not mean the server is down.

## What to check

At connect: a firewall may drop the traffic, and many networks and cloud providers block outbound port 25. At greeting: the port may expect implicit TLS.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureTimeout {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "timeout")'
```
{{< /tab >}}
{{< /tabs >}}

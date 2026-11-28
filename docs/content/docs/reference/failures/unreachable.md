---
title: unreachable
linkTitle: "unreachable"
description: "No route to the host or network."
weight: 3
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

No route to the host or network.

## What to check

Check routing on the probing host; with IPv6 addresses, check whether this network has IPv6 connectivity and retry with Network tcp4 (-4).

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureUnreachable {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "unreachable")'
```
{{< /tab >}}
{{< /tabs >}}

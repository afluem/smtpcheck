---
title: canceled
linkTitle: "canceled"
description: "The caller's context was canceled or its deadline passed. Probe also returns the context's error."
weight: 5
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The caller's context was canceled or its deadline passed. Probe also returns the context's error.

## What to check

Nothing about the server; give the probe more time.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 130 when interrupted with Ctrl-C or SIGINT
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureCanceled {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "canceled")'
```
{{< /tab >}}
{{< /tabs >}}

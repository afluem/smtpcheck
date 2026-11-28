---
title: limit
linkTitle: "limit"
description: "A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session."
weight: 9
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session.

## What to check

A real MTA does not do this; check what listens on the port.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureLimit {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "limit")'
```
{{< /tab >}}
{{< /tabs >}}

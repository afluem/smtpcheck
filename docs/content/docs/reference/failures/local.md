---
title: local
linkTitle: "local"
description: "A resource on the probing host was exhausted, such as file descriptors or ephemeral ports."
weight: 11
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

A resource on the probing host was exhausted, such as file descriptors or ephemeral ports.

## What to check

Reduce probe concurrency on this host.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureLocal {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "local")'
```
{{< /tab >}}
{{< /tabs >}}

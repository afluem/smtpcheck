---
title: closed
linkTitle: "closed"
description: "The connection was closed or reset by the server or a device in between."
weight: 6
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The connection was closed or reset by the server or a device in between.

## What to check

Servers close connections from clients they block (rate limits, reputation, geography). Check the server's logs for the probing address.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureClosed {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "closed")'
```
{{< /tab >}}
{{< /tabs >}}

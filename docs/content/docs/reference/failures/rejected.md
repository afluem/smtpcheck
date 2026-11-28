---
title: rejected
linkTitle: "rejected"
description: "The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text."
weight: 7
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text.

## What to check

Read the reply text and its enhanced status code. 421 and 554 at the greeting usually mean the server refuses the probing address.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureRejected {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "rejected")'
```
{{< /tab >}}
{{< /tabs >}}

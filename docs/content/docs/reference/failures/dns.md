---
title: dns
linkTitle: "dns"
description: "The target name did not resolve to any address."
weight: 1
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

## What it means

The target name did not resolve to any address.

## What to check

Check the spelling. For a mail domain, probe the host from its MX record (dig +short MX example.com) rather than the domain itself.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587; echo "exit $?"   # 1 when the session stopped early
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureDNS {
	fmt.Println(f.Stage, f.Err, f.Hint)
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == "dns")'
```
{{< /tab >}}
{{< /tabs >}}

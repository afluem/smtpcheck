---
title: extensions_changed_after_tls
linkTitle: "Extensions changed after TLS"
description: "Extensions changed after TLS. The extensions advertised after STARTTLS differ from those before it, ignoring STARTTLS itself. The message lists what was added, removed or changed."
weight: 4
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

**Extensions changed after TLS.** Reported at stage `ehlo_tls`.

## What it means

The extensions advertised after STARTTLS differ from those before it, ignoring STARTTLS itself. The message lists what was added, removed or changed.

## What to check

Usually expected: many servers offer AUTH only over TLS. A SIZE or AUTH that disappears after TLS can point to a different TLS-terminating front end.

## Detect it

{{< tabs >}}
{{< tab name="CLI" >}}
```bash
smtpcheck smtp.example.com:587 --fail-on extensions_changed_after_tls
```
{{< /tab >}}
{{< tab name="Go" >}}
```go
for _, f := range report.Findings {
	if f.Code == smtpcheck.FindingExtensionsChangedAfterTLS {
		fmt.Println(f.Message)
	}
}
```
{{< /tab >}}
{{< tab name="jq" >}}
```bash
smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == "extensions_changed_after_tls")'
```
{{< /tab >}}
{{< /tabs >}}

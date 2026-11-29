---
title: Go API
weight: 5
description: The smtpcheck Go API at a glance, with links to the full reference on pkg.go.dev.
---

The complete API documentation, with runnable examples, is on
[pkg.go.dev/github.com/ehloguild/smtpcheck](https://pkg.go.dev/github.com/ehloguild/smtpcheck).
This page is the map.

## Entry points

| Identifier | Purpose |
|---|---|
| `Probe(ctx, target) (*Report, error)` | Probe with default settings |
| `Prober` | Settings: `Timeout`, `TLS`, `HelloName`, `ServerName`, `RootCAs`, `Network`, `DialContext`, `Resolver`, `Progress` |
| `(*Prober).Probe(ctx, target)` | Probe with those settings; safe for concurrent use |
| `TLSMode` | `TLSAuto`, `TLSStartTLS`, `TLSImplicit`, `TLSNone`; implements `encoding.TextUnmarshaler` |
| `ErrInvalidTarget`, `ErrInvalidConfig` | Wrapped by the error for invalid input |
| `DefaultTimeout` | 30 seconds |
| `Version()` | Module version in the running binary |

## Results

| Type | Holds |
|---|---|
| `Report` | `Stages`, `Greeting`, `Extensions`, `ExtensionsAfterTLS`, `TLS`, `Findings`, `Failure`, timings and addresses |
| `Report.Err()`, `Report.Stage(name)`, `Report.Supports(keyword)` | Error view of the failure, stage lookup, extension check |
| `Stage`, `StageName` | One step: name, address, command, reply, duration, error |
| `Reply` | Code, enhanced status code, lines |
| `Extensions`, `Extension` | Advertised keywords and parameters; `Has`, `Get`, `Size`, `AuthMechanisms` |
| `TLS`, `Certificate` | Version, cipher suite, chain; `Trusted`, `HostnameMatches`, `Authenticated` |
| `Finding`, `FindingCode` | Observation with a stable code; `FindingCodes()`, `DocURL()`, `Explain()` |
| `Failure`, `FailureKind` | Where and why the session stopped, with `Hint`; `DocURL()`, `Explain()` |
| `ReportSchemaVersion` | Version of the JSON format |

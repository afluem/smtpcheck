---
title: Failure kinds
linkTitle: "Failure kinds"
description: "Every smtpcheck failure kind: why a session stopped and what to check."
weight: 4
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

When a session stops before QUIT, `failure` names the `stage`, a `kind` from this list, the
underlying `error`, a `hint` and a `doc_url`. A failure is evidence about the endpoint or the
network path; `Probe` returns an error only for invalid input or a canceled context.

| Kind | Meaning |
|---|---|
| [`dns`](dns/) | The target name did not resolve to any address. |
| [`refused`](refused/) | The remote host refused the TCP connection. |
| [`unreachable`](unreachable/) | No route to the host or network. |
| [`timeout`](timeout/) | No answer arrived within the probe's Timeout. It does not mean the server is down. |
| [`canceled`](canceled/) | The caller's context was canceled or its deadline passed. Probe also returns the context's error. |
| [`closed`](closed/) | The connection was closed or reset by the server or a device in between. |
| [`rejected`](rejected/) | The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text. |
| [`protocol`](protocol/) | The server sent something that is not valid SMTP at that point. |
| [`limit`](limit/) | A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session. |
| [`tls`](tls/) | The TLS handshake failed for a reason other than a timeout or a closed connection. |
| [`local`](local/) | A resource on the probing host was exhausted, such as file descriptors or ephemeral ports. |
| [`network`](network/) | Another network error, including a dialer policy that rejected the address. |

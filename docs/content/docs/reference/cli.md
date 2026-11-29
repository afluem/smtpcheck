---
title: CLI
description: "Flags, exit codes and output of the smtpcheck command."
weight: 1
---

<!-- Generated from `smtpcheck -h` by `just golden`. -->

`smtpcheck` is a thin layer over the Go library. Flags may come before or after the target.

```text
Usage: smtpcheck [flags] host:port
       smtpcheck mcp

Inspect an SMTP endpoint without sending mail: greeting, EHLO extensions,
STARTTLS or implicit TLS, the certificate, and the time each stage took.

Examples:
  smtpcheck smtp.example.com:587
  smtpcheck mx.example.com:25 --json
  smtpcheck smtp.example.com:465 --tls implicit
  smtpcheck smtp.example.com:587 --fail-on certificate_expired,starttls_not_advertised

smtpcheck mcp serves the probe to AI agents as an MCP server over stdio,
with the tools probe and explain_code. Add it to Claude Code with:
  claude mcp add smtpcheck -- smtpcheck mcp

Documentation:
  https://ehloguild.github.io/smtpcheck/

Flags:
  -4	use IPv4 only
  -6	use IPv6 only
  -cafile file
    	verify certificates against the PEM file instead of the system roots
  -fail-on codes
    	exit with status 3 if any of these comma-separated finding codes is reported ("any" for every code)
  -helo name
    	name to send with EHLO (default: the local address, as in [192.0.2.10])
  -json
    	print the report as JSON on stdout
  -servername name
    	name for SNI and the certificate check (default: the target host)
  -timeout duration
    	overall time limit for the probe (default 30s)
  -tls mode
    	TLS mode: auto, starttls, implicit or none
    	(auto means implicit on port 465, starttls elsewhere) (default auto)
  -version
    	print the version and exit

Exit status:
  0    the session ran to QUIT (findings do not change this unless --fail-on is set)
  1    the session stopped early; the output says where and why
  2    invalid usage, target or flag value
  3    the session ran to QUIT but reported a finding listed in --fail-on
  130  interrupted

With --json, stdout holds one JSON object: the report,
{"smtpcheck_version": ...} for --version, or
{"error": {"code": ..., "message": ...}} for exit status 2. -h prints this
help on stderr only.

Progress:
  While the probe waits, stderr shows the stage and the seconds spent out of
  --timeout, then erases that line before the report. It appears only when
  stderr is a terminal: a pipe, TERM=dumb or a detected AI agent (AI_AGENT,
  AGENT, CODEX_SANDBOX and similar) gets none.
```

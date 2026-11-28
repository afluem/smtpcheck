# smtpcheck for AI agents

This page is for coding agents and the people who configure them. It says how
to install smtpcheck, which command to run, and how to read the result without
over-concluding.

## Give your agent the skill

The skill tells an agent when smtpcheck applies and how to interpret it.

```bash
npx skills add ehloguild/smtpcheck
```

In Claude Code: `/plugin install smtpcheck --marketplace ehloguild/smtpcheck`.
The skill is [`skills/smtpcheck/SKILL.md`](../skills/smtpcheck/SKILL.md) and
follows the Agent Skills format, so Codex, Copilot and Cursor read it too.

## Install

```bash
go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh
go run github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest host:port --json
```

## The one command

```bash
smtpcheck host:port --json
```

- stdout is always exactly one JSON object, the report or an `error` object.
- Diagnostics go to stderr, there are no prompts, and color is never used
  outside a terminal.
- Exit status: 0 completed, 1 stopped early, 2 invalid input, 3 `--fail-on`
  matched, 130 interrupted.

## Reading the report

1. `failure`: `stage`, `kind`, `hint`, `doc_url`. If it is null, the
   session ran through QUIT.
2. `tls.authenticated`, then `trusted` and `hostname_matches`.
3. `findings[].code`, explained in [findings.md](findings.md).
4. `extensions` and `extensions_after_tls`: null means unknown.

Field semantics are in [json.md](json.md), and the schema is
[`schema/report/v1.json`](../schema/report/v1.json).

## Conclusions an agent should not draw

- A connect timeout on port 25 does not prove the server is down; outbound
  port 25 is often blocked on residential, CI and cloud networks.
- A clean report does not mean mail will be delivered or land in the inbox.
- An untrusted certificate on an MX does not mean delivery fails; MX-to-MX TLS
  is usually opportunistic.

## Why there is no MCP server

smtpcheck is a single read-only operation with no account or login. Coding
agents already run CLIs, and the JSON output plus the skill give them the same
information as a tool call. An MCP server would mainly serve chat-only clients,
and hosting one remotely would mean running a public SMTP prober. If chat
clients become a goal, a local `smtpcheck mcp` stdio command in its own module
is the planned shape.

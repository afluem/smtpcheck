---
title: Use with AI agents
weight: 6
description: "Give agents the smtpcheck MCP server or skill, and rely on its JSON contract."
---

smtpcheck is designed so an agent can find it, run it and interpret the
result without guessing. There are two ways in: the MCP server, for any app
that speaks the Model Context Protocol, and the skill, for coding agents that
run shell commands.

## Use the MCP server

`smtpcheck mcp` runs an MCP server over stdin and stdout. It is part of the
same binary, runs on your machine and probes from your network, and needs no
account, key or hosted service. It speaks MCP revision 2026-07-28, where
each request carries its protocol version and `server/discover` describes
the server, and the earlier revisions that start with `initialize`
(2025-11-25, 2025-06-18, 2024-11-05), so current and older clients both
connect. Install smtpcheck first ([Installation](../../installation/)),
then add the server:

{{< tabs >}}
{{< tab name="Claude Code" >}}
```bash
claude mcp add smtpcheck -- smtpcheck mcp
```

The plugin (`/plugin install smtpcheck --marketplace ehloguild/smtpcheck`)
adds this server and the skill in one step.
{{< /tab >}}
{{< tab name="JSON config" >}}
For apps configured with an `mcpServers` JSON file, such as Cursor or Claude
Desktop:

```json
{
  "mcpServers": {
    "smtpcheck": { "command": "smtpcheck", "args": ["mcp"] }
  }
}
```
{{< /tab >}}
{{< /tabs >}}

| Tool           | Arguments                                                                 | Returns                                                                 |
| -------------- | ------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `probe`        | `target` (required, `host:port`), `tls`, `timeout_seconds`, `server_name`, `network` | The JSON report, the same as `--json`                                    |
| `explain_code` | `code` (a `findings[].code` or `failure.kind`)                            | What it means, what to check, and its documentation page                |

- Both tools are read-only. `probe` sends only EHLO, HELO, STARTTLS and QUIT,
  never mail or credentials.
- A server that does not answer or rejects the session is a normal result,
  read from `failure`; the tool reports an error only for invalid arguments.
- The probe leaves from the machine running the server, so outbound port 25
  is often blocked there, as it is for the CLI.
- At most 4 probes run at once, and one per target. A call over either
  limit returns a tool error that says so; retry when a probe finishes.

## Install the skill

The skill tells an agent when smtpcheck applies, which command to run and what
not to conclude. It follows the open Agent Skills format, so Claude Code,
Codex, Copilot and Cursor read it.

{{< tabs >}}
{{< tab name="Any agent" >}}
```bash
npx skills add ehloguild/smtpcheck
```
{{< /tab >}}
{{< tab name="Claude Code" >}}
```text
/plugin install smtpcheck --marketplace ehloguild/smtpcheck
```

This installs the skill and the MCP server. Claude Code before 2.1.275 takes
two steps:

```text
/plugin marketplace add ehloguild/smtpcheck
/plugin install smtpcheck@ehloguild
```

Update with `claude plugin update smtpcheck@ehloguild`; the plugin version
follows smtpcheck releases.
{{< /tab >}}
{{< /tabs >}}

### For a whole team

Commit this to `.claude/settings.json` in your repository. Claude Code offers
the marketplace when someone trusts the folder, and each person installs once
with `claude plugin install smtpcheck@ehloguild --scope project`:

```json
{
  "extraKnownMarketplaces": {
    "ehloguild": {
      "source": { "source": "github", "repo": "ehloguild/smtpcheck" }
    }
  },
  "enabledPlugins": {
    "smtpcheck@ehloguild": true
  }
}
```

The skill source is
[`skills/smtpcheck/SKILL.md`](https://github.com/ehloguild/smtpcheck/blob/main/skills/smtpcheck/SKILL.md).

## The contract agents rely on

- `smtpcheck host:port --json` prints exactly one JSON object on stdout: the
  report, or `{"error": {"code", "message"}}` with exit status 2.
- The report carries `schema_version` and follows a published
  [JSON Schema](https://raw.githubusercontent.com/ehloguild/smtpcheck/main/schema/report/v1.json).
- `failure.hint` says what to check next; `failure.doc_url` and every
  `findings[].doc_url` link to a page in this site.
- No prompts, no color outside a terminal, diagnostics on stderr, stable exit
  codes. The progress line people see while a probe waits is never drawn
  for a pipe or for an agent that sets `AI_AGENT`, `AGENT` or a known vendor
  marker such as `CODEX_SANDBOX`.

## Documentation for agents

- [`/llms.txt`](/llms.txt) indexes this site.
- Every page is also available as Markdown: replace the trailing slash of its
  URL with `.md`, for example
  [`/docs/quickstart.md`](/docs/quickstart.md). The page menu can
  also copy it or open it in ChatGPT or Claude.
- The repository has an `llms.txt` and a `context7.json` for library indexes.

## What agents should not conclude

- A `connect` timeout on port 25 does not mean the server is down.
- A clean report does not mean mail will be delivered.
- An untrusted certificate on an MX does not mean delivery fails.

---
title: Use with AI agents
weight: 6
description: Give coding agents the smtpcheck skill, and rely on its JSON contract.
---

smtpcheck is designed so an agent can find it, run it and interpret the
result without guessing.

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
{{< /tab >}}
{{< /tabs >}}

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

- [`/llms.txt`](/smtpcheck/llms.txt) indexes this site.
- Every page is also available as Markdown: replace the trailing slash of its
  URL with `.md`, for example
  [`/docs/quickstart.md`](/smtpcheck/docs/quickstart.md). The page menu can
  also copy it or open it in ChatGPT or Claude.
- The repository has an `llms.txt` and a `context7.json` for library indexes.

## What agents should not conclude

- A `connect` timeout on port 25 does not mean the server is down.
- A clean report does not mean mail will be delivered.
- An untrusted certificate on an MX does not mean delivery fails.

## Why there is no MCP server

smtpcheck is one read-only operation with no account or login. Coding agents
already run CLIs, and the JSON output plus the skill give them what a tool
call would. A local `smtpcheck mcp` command is planned only if chat-only
clients become a goal.

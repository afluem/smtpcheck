---
title: smtpcheck
layout: hextra-home
description: Inspect an SMTP server without sending mail. Every stage timed, TLS and certificates checked, failures explained.
---

{{< hextra/hero-badge link="https://github.com/ehloguild/smtpcheck" >}}
  <div class="hx:w-2 hx:h-2 hx:rounded-full hx:bg-primary-400"></div>
  <span>Open source - Go library and CLI - Apache-2.0</span>
  {{< icon name="arrow-circle-right" attributes="height=14" >}}
{{< /hextra/hero-badge >}}

<div class="hx:mt-6 hx:mb-6">
{{< hextra/hero-headline >}}
  Inspect any SMTP server.&nbsp;<br class="hx:sm:block hx:hidden" />Send nothing.
{{< /hextra/hero-headline >}}
</div>

<div class="hx:mb-10">
{{< hextra/hero-subtitle >}}
  smtpcheck turns one SMTP session into structured evidence:&nbsp;<br class="hx:sm:block hx:hidden" />every stage timed, TLS and certificates checked, failures explained.
{{< /hextra/hero-subtitle >}}
</div>

<div class="hx:flex hx:flex-wrap hx:gap-3 hx:items-center">
{{< hextra/hero-button text="Quickstart" link="docs/quickstart" >}}
{{< hextra/hero-button text="View on GitHub" link="https://github.com/ehloguild/smtpcheck" style="background: transparent; color: inherit; border: 1px solid rgb(148 163 184 / 0.4);" >}}
</div>

<div class="smtp-install"><span class="t-dim">$</span> go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest</div>

{{< terminal >}}

<div class="hx:mt-16"></div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Every stage, timed"
    subtitle="Resolve, connect, greeting, EHLO, STARTTLS, TLS, EHLO again and QUIT, each with its reply and a monotonic duration. A stage that never ran is absent, not zero."
    style="background: radial-gradient(ellipse at 50% 80%,rgba(13,159,122,0.16),hsla(0,0%,100%,0));"
  >}}
  {{< hextra/feature-card
    title="Encrypted is not authenticated"
    subtitle="The probe completes the handshake with any certificate so it can describe it, then checks trust, hostname and validity separately. An unverified chain is never reported as trusted."
    style="background: radial-gradient(ellipse at 50% 80%,rgba(56,189,248,0.14),hsla(0,0%,100%,0));"
  >}}
  {{< hextra/feature-card
    title="Before and after STARTTLS"
    subtitle="Extensions are parsed into keywords and parameters, kept separately for each side of the TLS upgrade, and compared. Many servers offer AUTH only after TLS; now you can see it."
    style="background: radial-gradient(ellipse at 50% 80%,rgba(168,85,247,0.13),hsla(0,0%,100%,0));"
  >}}
  {{< hextra/feature-card
    title="Failures are evidence"
    subtitle="A refused connection, a 554 greeting or a slow server is an observation, not an error. The report keeps everything seen before the failure, names the stage and kind, and suggests what to check."
  >}}
  {{< hextra/feature-card
    title="Built for agents"
    subtitle="One JSON object on stdout, a versioned JSON Schema, stable finding codes with a doc page each, an Agent Skill, llms.txt and a Markdown version of every page."
  >}}
  {{< hextra/feature-card
    title="Safe with hostile servers"
    subtitle="Bounded lines, replies and sessions, one deadline from DNS to QUIT, escaped terminal output, and only EHLO, HELO, STARTTLS and QUIT on the wire. No dependencies outside the Go standard library."
  >}}
{{< /hextra/feature-grid >}}

<div class="hx:mt-16"></div>

<div style="width:100%">

{{< cards cols="3" >}}
  {{< card link="docs/quickstart" title="Quickstart" icon="lightning-bolt" subtitle="Install and run your first probe in under a minute." >}}
  {{< card link="docs/guides/mail-not-sending" title="Debug mail that will not send" icon="support" subtitle="From timeout to root cause, stage by stage." >}}
  {{< card link="docs/guides/go-library" title="Embed the Go library" icon="code" subtitle="Probe, read the Report, handle partial results." >}}
  {{< card link="docs/guides/ci-monitoring" title="Gate CI and monitor" icon="chart-bar" subtitle="--fail-on, exit codes and metrics from the report." >}}
  {{< card link="docs/guides/ai-agents" title="Use with AI agents" icon="sparkles" subtitle="Skill, plugin, JSON contract and llms.txt." >}}
  {{< card link="docs/reference/findings" title="Findings reference" icon="book-open" subtitle="Every code: what it means and what to check." >}}
{{< /cards >}}

</div>

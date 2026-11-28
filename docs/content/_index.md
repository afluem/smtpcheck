---
title: smtpcheck
layout: hextra-home
description: Inspect an SMTP server without sending mail. Every stage timed, TLS and certificates checked, failures explained.
---

<section class="eg-hero not-prose">
<div>
<span class="eg-eyebrow">Open source - Go library and CLI - Apache-2.0</span>
<h1 class="eg-display">Inspect any SMTP server.<br><em>Send nothing.</em></h1>
<p class="eg-lead">smtpcheck turns one SMTP session into structured evidence: every stage timed, TLS and certificates checked, failures explained.</p>
<div class="eg-actions">
<a class="eg-button eg-button--primary" href="docs/quickstart/">Quickstart</a>
<a class="eg-button" href="https://github.com/ehloguild/smtpcheck">View on GitHub</a>
</div>
{{< install command="go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest" >}}
</div>
<div class="eg-hero-object">
{{< stamp port="587" caption="Submission" name="smtpcheck" size="lg" >}}
{{< postmark top="EHLO GUILD" bottom="INSPECTED" day="0 MAIL" year="SENT" wide="true" >}}
</div>
</section>

<section class="eg-section not-prose">
<span class="eg-eyebrow">One session</span>
<h2 class="eg-title">Every stage, on the record.</h2>
<p class="eg-lead">One probe against a submission server: the replies, the timings, the certificate and what changed after STARTTLS.</p>

{{< receipt title="smtpcheck output" target="smtp.example.com:587" >}}
<span class="eg-prompt">$</span> smtpcheck smtp.example.com:587
smtp.example.com:587  <span class="eg-dim">starttls</span>

  resolve     203.0.113.25, 2001:db8::25                         <span class="eg-dim">3.2ms</span>
  connect     203.0.113.25:587                                  <span class="eg-dim">24.1ms</span>
  greeting    220 smtp.example.com ESMTP ready                  <span class="eg-dim">18.4ms</span>
  ehlo        250 smtp.example.com, 3 extensions                <span class="eg-dim">12.0ms</span>
  starttls    220 2.0.0 Ready to start TLS                       <span class="eg-dim">5.3ms</span>
  tls         TLS 1.3, TLS_AES_128_GCM_SHA256                   <span class="eg-dim">41.7ms</span>
  ehlo (tls)  250 smtp.example.com, 7 extensions                <span class="eg-dim">11.2ms</span>
  quit        221 2.0.0 Bye                                      <span class="eg-dim">2.0ms</span>
                                                               131.4ms

  certificate CN=smtp.example.com
              <span class="eg-dim">issued by CN=Example Issuing CA,O=Example</span>
              <span class="eg-ok">trusted</span>, <span class="eg-ok">matches smtp.example.com</span>, expires 2026-12-28 (30 days)
  extensions  PIPELINING, SIZE 35882577, AUTH PLAIN LOGIN,
              ENHANCEDSTATUSCODES, 8BITMIME, SMTPUTF8, CHUNKING

Findings
  <span class="eg-warn">extensions_changed_after_tls</span> <span class="eg-dim">(ehlo_tls)</span>
    After TLS the server added AUTH PLAIN LOGIN, ENHANCEDSTATUSCODES, 8BITMIME,
    SMTPUTF8, CHUNKING.
{{< /receipt >}}

</section>

<div class="hx:mt-16"></div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Every stage, timed"
    subtitle="Resolve, connect, greeting, EHLO, STARTTLS, TLS, EHLO again and QUIT, each with its reply and a monotonic duration. A stage that never ran is absent, not zero."
  >}}
  {{< hextra/feature-card
    title="Encrypted is not authenticated"
    subtitle="The probe completes the handshake with any certificate so it can describe it, then checks trust, hostname and validity separately. An unverified chain is never reported as trusted."
  >}}
  {{< hextra/feature-card
    title="Before and after STARTTLS"
    subtitle="Extensions are parsed into keywords and parameters, kept separately for each side of the TLS upgrade, and compared. Many servers offer AUTH only after TLS; now you can see it."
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

<div class="hx:w-full">

{{< cards cols="3" >}}
  {{< card link="docs/quickstart" title="Quickstart" icon="lightning-bolt" subtitle="Install and run your first probe in under a minute." >}}
  {{< card link="docs/guides/mail-not-sending" title="Debug mail that will not send" icon="support" subtitle="From timeout to root cause, stage by stage." >}}
  {{< card link="docs/guides/go-library" title="Embed the Go library" icon="code" subtitle="Probe, read the Report, handle partial results." >}}
  {{< card link="docs/guides/ci-monitoring" title="Gate CI and monitor" icon="chart-bar" subtitle="--fail-on, exit codes and metrics from the report." >}}
  {{< card link="docs/guides/ai-agents" title="Use with AI agents" icon="sparkles" subtitle="Skill, plugin, JSON contract and llms.txt." >}}
  {{< card link="docs/reference/findings" title="Findings reference" icon="book-open" subtitle="Every code: what it means and what to check." >}}
{{< /cards >}}

</div>

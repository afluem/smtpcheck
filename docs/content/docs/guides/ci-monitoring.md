---
title: Gate CI and monitor endpoints
weight: 3
description: Use exit codes, --fail-on and the JSON report in CI jobs, cron checks and monitoring systems.
---

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The session ran through QUIT; findings do not change this unless `--fail-on` is set |
| 1 | The session stopped early; the output says where and why |
| 2 | Invalid usage, target or flag value |
| 3 | The session ran through QUIT, but a finding listed in `--fail-on` was reported |
| 130 | Interrupted |

Exit status 1 covers a refusal and a timeout alike. A timeout, a closed
connection or a resolver failure can be transient, and the probe never
retries (RFC 5321 section 4.5.3.2.1 gives a server 5 minutes to send its
greeting). Before failing a job on them, read `failure.kind` from `--json`
and probe once more after a pause:

```bash
for attempt in 1 2; do
  smtpcheck smtp.example.com:587 --json > report.json && break
  kind=$(jq -r '.failure.kind // empty' report.json)
  case "$kind" in timeout|closed|dns|network) sleep 30 ;; *) break ;; esac
done
jq -e '.failure == null' report.json > /dev/null
```

## Fail on what matters to you

Findings have no severity, because their importance depends on the endpoint.
Choose the ones that should fail your job:

```bash
smtpcheck smtp.example.com:587 \
  --fail-on certificate_expired,certificate_untrusted,certificate_hostname_mismatch,starttls_not_advertised
```

`--fail-on any` fails on every finding. Unknown codes are rejected with exit
status 2, so a typo cannot silently disable a check.

## GitHub Actions

```yaml
jobs:
  smtp:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: "1.27.x"
      - run: go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@v0.4.0 # x-release-please-version
      - run: smtpcheck smtp.example.com:587 --fail-on certificate_expired,starttls_not_advertised
```

Pin `actions/setup-go` by commit SHA in your own workflows. Outbound port 25
is often blocked on hosted CI runners, so check submission ports from CI.

## Cron and logs

```bash
smtpcheck smtp.example.com:587 --json | jq -c . >> /var/log/smtpcheck.jsonl
```

`--json` prints the report indented over many lines; `jq -c .` puts each
report on one line, so every line of the file is one complete report with
`schema_version` that log pipelines can parse directly.

## Metrics from Go

```go
report, err := prober.Probe(ctx, target)
if err != nil {
	return err
}
up := 0.0
if report.Failure == nil {
	up = 1
}
smtpUp.WithLabelValues(target).Set(up)
for _, s := range report.Stages {
	stageSeconds.WithLabelValues(target, string(s.Name)).Set(s.Duration.Seconds())
}
if report.TLS != nil && len(report.TLS.Certificates) > 0 {
	certExpiry.WithLabelValues(target).Set(float64(report.TLS.Certificates[0].NotAfter.Unix()))
}
```

Stages that did not run are absent from `Stages`, so a missing series means
"not reached", never a zero duration.

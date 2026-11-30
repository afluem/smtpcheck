---
title: Probe user-supplied targets safely
weight: 5
description: Add an address policy when a service lets users choose what smtpcheck connects to.
---

If your service accepts a host from a user and probes it, that user chooses
where your servers connect. Without a policy, they can point it at
`127.0.0.1:25`, a cloud metadata address or an internal relay.

smtpcheck does not block private addresses by default, because probing
internal relays is one of its main uses. It gives you the hook to enforce
your own policy at the right place.

## Check the address that is actually dialed

The probe resolves the name once and calls `Prober.DialContext` with the
resolved `ip:port`. A `net.Dialer` `ControlContext` check runs on that exact
address, just before the socket connects, so DNS rebinding cannot swap the
address between your check and the connection.

```go
dialer := &net.Dialer{
	ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		a := ap.Addr().Unmap()
		if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return fmt.Errorf("refusing to connect to non-public address %s", a)
		}
		return nil
	},
}
p := smtpcheck.Prober{DialContext: dialer.DialContext, Timeout: 15 * time.Second}
```

A rejected address appears as a `connect` stage with the policy's error, and
`failure.kind` is `network`. No byte is sent to that address.

## Also yours

- Restrict ports to the ones your product supports (25, 465, 587).
- Rate-limit probes per user and per target, and cap concurrency. The MCP
  server does this for one agent session (4 probes at once, one per
  target); a service shared by many users needs its own limits.
- Redact banners and certificate subjects before showing stored reports to
  other users.

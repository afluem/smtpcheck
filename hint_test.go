package smtpcheck_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
)

func TestConnectTimeoutHintNamesPort25OnlyForPort25(t *testing.T) {
	hang := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, tc := range []struct {
		target, want, notWant string
	}{
		{"192.0.2.1:25", "outbound port 25", "SMTP host name"},
		{"192.0.2.1:587", "SMTP host name", "port 25"},
	} {
		p := &smtpcheck.Prober{Timeout: 100 * time.Millisecond, DialContext: hang}
		r := mustProbe(t, p, tc.target)
		wantFailure(t, r, "connect", smtpcheck.FailureTimeout)
		if !strings.Contains(r.Failure.Hint, tc.want) || strings.Contains(r.Failure.Hint, tc.notWant) {
			t.Errorf("%s: Hint = %q; want it to mention %q and not %q", tc.target, r.Failure.Hint, tc.want, tc.notWant)
		}
	}
}

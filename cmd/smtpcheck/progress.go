package main

import (
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ehloguild/smtpcheck"
)

var frames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

const (
	progressDelay    = 150 * time.Millisecond
	progressInterval = 80 * time.Millisecond
	clearLine        = "\r\x1b[2K"
	maxSubject       = 40
)

var agentMarkers = []string{
	"AI_AGENT", "AGENT",
	"CODEX_SANDBOX", "CODEX_CI", "CODEX_THREAD_ID",
	"GEMINI_CLI", "CURSOR_AGENT", "COPILOT_CLI", "OPENCODE", "CLAUDE_CODE_CHILD_SESSION",
}

// showProgress reports whether a progress line may be drawn on stderr: only
// for a person at a terminal, never for a pipe, TERM=dumb or a detected AI
// agent, whose terminal output is read as text.
func showProgress(stderrIsTerminal, stdoutIsTerminal bool, getenv func(string) string) bool {
	if getenv("TERM") == "dumb" || !stderrIsTerminal {
		return false
	}
	for _, env := range agentMarkers {
		if v := getenv(env); v != "" && v != "0" && !strings.EqualFold(v, "false") {
			return false
		}
	}
	return getenv("CLAUDECODE") != "1" || stdoutIsTerminal
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// progress draws one line on a terminal that says which stage the probe is
// waiting for and how long it has waited against the timeout. It draws
// nothing until progressDelay has passed and erases its line when stopped,
// so the report that follows is the same as without it.
type progress struct {
	w       io.Writer
	timeout time.Duration
	start   time.Time

	mu    sync.Mutex
	label string

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

func startProgress(w io.Writer, timeout time.Duration) *progress {
	p := &progress{w: w, timeout: timeout, start: time.Now(), stop: make(chan struct{})}
	p.wg.Go(p.run)
	return p
}

// stage records the stage that just started; it matches the signature of
// smtpcheck.Prober.Progress.
func (p *progress) stage(name smtpcheck.StageName, subject string) {
	label := stageLabel(name, subject)
	p.mu.Lock()
	p.label = label
	p.mu.Unlock()
}

// Stop erases the line, if one was drawn, and returns once nothing more
// will be written. Calling it again does nothing.
func (p *progress) Stop() {
	p.once.Do(func() {
		close(p.stop)
		p.wg.Wait()
	})
}

func (p *progress) run() {
	delay := time.NewTimer(progressDelay)
	defer delay.Stop()
	select {
	case <-p.stop:
		return
	case <-delay.C:
	}
	tick := time.NewTicker(progressInterval)
	defer tick.Stop()
	for frame := 0; ; frame++ {
		_, _ = io.WriteString(p.w, clearLine+p.line(frame, time.Since(p.start)))
		select {
		case <-p.stop:
			_, _ = io.WriteString(p.w, clearLine)
			return
		case <-tick.C:
		}
	}
}

func (p *progress) line(frame int, elapsed time.Duration) string {
	p.mu.Lock()
	label := p.label
	p.mu.Unlock()
	if label == "" {
		label = "Starting"
	}
	return frames[frame%len(frames)] + " " + label + " (" + strconv.Itoa(int(elapsed/time.Second)) + "s of " + p.timeout.String() + ")"
}

func stageLabel(name smtpcheck.StageName, subject string) string {
	if len(subject) > maxSubject {
		subject = subject[:maxSubject-3] + "..."
	}
	switch name {
	case smtpcheck.StageResolve:
		return "Resolving " + subject
	case smtpcheck.StageConnect:
		return "Connecting to " + subject
	case smtpcheck.StageTLS:
		return "TLS handshake with " + subject
	case smtpcheck.StageGreeting:
		return "Waiting for the server greeting"
	case smtpcheck.StageEHLO:
		return "Sending EHLO"
	case smtpcheck.StageHELO:
		return "Sending HELO"
	case smtpcheck.StageSTARTTLS:
		return "Sending STARTTLS"
	case smtpcheck.StageEHLOTLS:
		return "Sending EHLO over TLS"
	case smtpcheck.StageQUIT:
		return "Sending QUIT"
	}
	return string(name)
}

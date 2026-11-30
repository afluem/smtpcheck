// Package reply reads SMTP replies from an untrusted server within fixed
// size limits.
package reply

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

const (
	MaxLineLength    = 4096
	RFCMaxLineLength = 512
	MaxLines         = 128
	MaxSessionBytes  = 64 << 10
)

var (
	ErrLineTooLong     = fmt.Errorf("reply line longer than %d bytes", MaxLineLength)
	ErrTooManyLines    = fmt.Errorf("reply longer than %d lines", MaxLines)
	ErrSessionTooLarge = fmt.Errorf("server sent more than %d KiB of replies", MaxSessionBytes>>10)
)

// ProtocolError reports a reply that is not valid SMTP.
type ProtocolError struct{ Msg string }

func (e *ProtocolError) Error() string { return e.Msg }

// Errorf returns a *ProtocolError with a formatted message.
func Errorf(format string, args ...any) error {
	return &ProtocolError{fmt.Sprintf(format, args...)}
}

// Reply is one reply: the code, the RFC 3463 enhanced code of the first
// line when its class matches, and the text of every line.
type Reply struct {
	Code     int
	Enhanced string
	Lines    []string
}

// Notes records deviations seen while reading a reply that did not stop it.
type Notes struct {
	LongestLine int
	BareLF      bool
	BareCR      bool
}

// Reader reads consecutive replies. used counts the bytes read across every
// Reader of a session; reading past MaxSessionBytes fails.
type Reader struct {
	br   *bufio.Reader
	used *int
}

// NewReader returns a Reader that reads from r and adds to *used.
func NewReader(r io.Reader, used *int) *Reader {
	return &Reader{br: bufio.NewReaderSize(r, MaxLineLength), used: used}
}

// Buffered returns the number of bytes read from the connection but not yet
// consumed, such as data a server sent after its STARTTLS reply.
func (rr *Reader) Buffered() int { return rr.br.Buffered() }

// Read reads one complete reply. On error, the returned Reply holds the lines
// read before it.
func (rr *Reader) Read() (Reply, Notes, error) {
	var (
		rep   Reply
		notes Notes
	)
	for {
		line, err := rr.readLine(&notes)
		if err != nil {
			return rep, notes, err
		}
		code, final, text, err := parseReplyLine(line)
		if err != nil {
			return rep, notes, err
		}
		if len(rep.Lines) > 0 && code != rep.Code {
			return rep, notes, Errorf("reply code changed from %d to %d within one reply", rep.Code, code)
		}
		if len(rep.Lines) == 0 {
			rep.Code = code
			rep.Enhanced = parseEnhanced(code, text)
		}
		rep.Lines = append(rep.Lines, text)
		if final {
			return rep, notes, nil
		}
		if len(rep.Lines) >= MaxLines {
			return rep, notes, ErrTooManyLines
		}
	}
}

func (rr *Reader) readLine(notes *Notes) (string, error) {
	raw, err := rr.br.ReadSlice('\n')
	*rr.used += len(raw)
	if *rr.used > MaxSessionBytes {
		return "", ErrSessionTooLarge
	}
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", ErrLineTooLong
	case errors.Is(err, io.EOF) && len(raw) > 0:
		return "", io.ErrUnexpectedEOF
	case err != nil:
		return "", err
	}
	notes.LongestLine = max(notes.LongestLine, len(raw))
	line := raw[:len(raw)-1]
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	} else {
		notes.BareLF = true
	}
	if bytes.IndexByte(line, '\r') >= 0 {
		notes.BareCR = true
	}
	return string(line), nil
}

func parseReplyLine(line string) (code int, final bool, text string, err error) {
	if len(line) < 3 || !validReplyCode(line[0], line[1], line[2]) {
		return 0, false, "", Errorf("invalid reply line %s", Quote(line))
	}
	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	switch {
	case len(line) == 3:
		return code, true, "", nil
	case line[3] == ' ':
		return code, true, line[4:], nil
	case line[3] == '-':
		return code, false, line[4:], nil
	}
	return 0, false, "", Errorf("invalid separator after reply code in %s", Quote(line))
}

func validReplyCode(a, b, c byte) bool {
	return '2' <= a && a <= '5' && '0' <= b && b <= '5' && '0' <= c && c <= '9'
}

func parseEnhanced(code int, text string) string {
	class := byte('0' + code/100)
	if class != '2' && class != '4' && class != '5' {
		return ""
	}
	if len(text) < 5 || text[0] != class || text[1] != '.' {
		return ""
	}
	i := 2
	n := countDigits(text[i:])
	if n < 1 || n > 3 || (n > 1 && text[i] == '0') || i+n >= len(text) || text[i+n] != '.' {
		return ""
	}
	i += n + 1
	n = countDigits(text[i:])
	if n < 1 || n > 3 || (n > 1 && text[i] == '0') {
		return ""
	}
	i += n
	if i < len(text) && text[i] != ' ' {
		return ""
	}
	return text[:i]
}

func countDigits(s string) int {
	n := 0
	for n < len(s) && '0' <= s[n] && s[n] <= '9' {
		n++
	}
	return n
}

// Quote quotes s for an error message, truncated to 64 bytes.
func Quote(s string) string {
	const limit = 64
	if len(s) > limit {
		return fmt.Sprintf("%q...", s[:limit])
	}
	return fmt.Sprintf("%q", s)
}

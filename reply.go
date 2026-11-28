package smtpcheck

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	maxLineLength    = 4096
	rfcMaxLineLength = 512
	maxReplyLines    = 128
	maxSessionBytes  = 64 << 10
)

var (
	errLineTooLong     = fmt.Errorf("reply line longer than %d bytes", maxLineLength)
	errTooManyLines    = fmt.Errorf("reply longer than %d lines", maxReplyLines)
	errSessionTooLarge = fmt.Errorf("server sent more than %d KiB of replies", maxSessionBytes>>10)
)

type protocolError struct{ msg string }

func (e *protocolError) Error() string { return e.msg }

func protocolErrorf(format string, args ...any) error {
	return &protocolError{fmt.Sprintf(format, args...)}
}

// Reply is one SMTP reply as the server sent it.
//
// Lines holds the text of every line in order, without the reply code, the
// separator or the line ending. A reply of only "250" has one empty line.
type Reply struct {
	// Code is the three-digit reply code, for example 250.
	Code int `json:"code"`

	// Enhanced is the RFC 3463 enhanced status code at the start of the
	// first line, for example "5.7.1", or empty if the line has none or its
	// class digit does not match Code.
	Enhanced string `json:"enhanced_code,omitempty"`

	// Lines is the text of each reply line.
	Lines []string `json:"lines"`
}

// Text returns the reply lines joined by newlines. It returns an empty string
// for a nil Reply.
func (r *Reply) Text() string {
	if r == nil {
		return ""
	}
	return strings.Join(r.Lines, "\n")
}

func (r *Reply) String() string {
	if r == nil {
		return ""
	}
	if len(r.Lines) == 0 || r.Lines[0] == "" {
		return fmt.Sprintf("%d", r.Code)
	}
	return fmt.Sprintf("%d %s", r.Code, r.Lines[0])
}

type replyNotes struct {
	longestLine int
	bareLF      bool
}

type replyReader struct {
	br   *bufio.Reader
	used *int
}

func newReplyReader(r io.Reader, used *int) *replyReader {
	return &replyReader{br: bufio.NewReaderSize(r, maxLineLength), used: used}
}

func (rr *replyReader) buffered() int { return rr.br.Buffered() }

func (rr *replyReader) read() (Reply, replyNotes, error) {
	var (
		rep   Reply
		notes replyNotes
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
			return rep, notes, protocolErrorf("reply code changed from %d to %d within one reply", rep.Code, code)
		}
		if len(rep.Lines) == 0 {
			rep.Code = code
			rep.Enhanced = parseEnhanced(code, text)
		}
		rep.Lines = append(rep.Lines, text)
		if final {
			return rep, notes, nil
		}
		if len(rep.Lines) >= maxReplyLines {
			return rep, notes, errTooManyLines
		}
	}
}

func (rr *replyReader) readLine(notes *replyNotes) (string, error) {
	raw, err := rr.br.ReadSlice('\n')
	*rr.used += len(raw)
	if *rr.used > maxSessionBytes {
		return "", errSessionTooLarge
	}
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", errLineTooLong
	case errors.Is(err, io.EOF) && len(raw) > 0:
		return "", io.ErrUnexpectedEOF
	case err != nil:
		return "", err
	}
	notes.longestLine = max(notes.longestLine, len(raw))
	line := raw[:len(raw)-1]
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	} else {
		notes.bareLF = true
	}
	return string(line), nil
}

func parseReplyLine(line string) (code int, final bool, text string, err error) {
	if len(line) < 3 || !validReplyCode(line[0], line[1], line[2]) {
		return 0, false, "", protocolErrorf("invalid reply line %s", quoteTrunc(line))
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
	return 0, false, "", protocolErrorf("invalid separator after reply code in %s", quoteTrunc(line))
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
	if n < 1 || n > 3 || i+n >= len(text) || text[i+n] != '.' {
		return ""
	}
	i += n + 1
	n = countDigits(text[i:])
	if n < 1 || n > 3 {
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

func quoteTrunc(s string) string {
	const limit = 64
	if len(s) > limit {
		return fmt.Sprintf("%q...", s[:limit])
	}
	return fmt.Sprintf("%q", s)
}

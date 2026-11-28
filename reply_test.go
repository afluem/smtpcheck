package smtpcheck

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestReadReply(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		want      Reply
		wantErr   error
		wantKind  string
		longest   int
		wantBare  bool
		wantLines int
	}{
		{name: "single line", in: "220 mx.test ESMTP\r\n", want: Reply{Code: 220, Lines: []string{"mx.test ESMTP"}}},
		{name: "code only", in: "250\r\n", want: Reply{Code: 250, Lines: []string{""}}},
		{name: "code and space", in: "250 \r\n", want: Reply{Code: 250, Lines: []string{""}}},
		{name: "multiline", in: "250-mx.test\r\n250-SIZE 100\r\n250 STARTTLS\r\n",
			want: Reply{Code: 250, Lines: []string{"mx.test", "SIZE 100", "STARTTLS"}}},
		{name: "empty continuation", in: "250-\r\n250 ok\r\n", want: Reply{Code: 250, Lines: []string{"", "ok"}}},
		{name: "enhanced code", in: "550 5.7.1 Relaying denied\r\n",
			want: Reply{Code: 550, Enhanced: "5.7.1", Lines: []string{"5.7.1 Relaying denied"}}},
		{name: "enhanced code alone", in: "250 2.0.0\r\n", want: Reply{Code: 250, Enhanced: "2.0.0", Lines: []string{"2.0.0"}}},
		{name: "enhanced class mismatch", in: "550 4.7.1 nope\r\n", want: Reply{Code: 550, Lines: []string{"4.7.1 nope"}}},
		{name: "enhanced needs separator", in: "250 2.0.0x\r\n", want: Reply{Code: 250, Lines: []string{"2.0.0x"}}},
		{name: "enhanced not for 3xx", in: "354 3.0.0 go\r\n", want: Reply{Code: 354, Lines: []string{"3.0.0 go"}}},
		{name: "enhanced three digit parts", in: "451 4.123.456 x\r\n",
			want: Reply{Code: 451, Enhanced: "4.123.456", Lines: []string{"4.123.456 x"}}},
		{name: "enhanced four digits rejected", in: "451 4.1234.5 x\r\n", want: Reply{Code: 451, Lines: []string{"4.1234.5 x"}}},
		{name: "bare LF", in: "220 hi\n", want: Reply{Code: 220, Lines: []string{"hi"}}, wantBare: true},
		{name: "code changes", in: "250-a\r\n251 b\r\n", want: Reply{Code: 250, Lines: []string{"a"}}, wantKind: "protocol"},
		{name: "no separator", in: "250x\r\n", wantKind: "protocol"},
		{name: "short", in: "25\r\n", wantKind: "protocol"},
		{name: "letters", in: "abc hello\r\n", wantKind: "protocol"},
		{name: "first digit 1", in: "150 x\r\n", wantKind: "protocol"},
		{name: "first digit 6", in: "650 x\r\n", wantKind: "protocol"},
		{name: "second digit 6", in: "260 x\r\n", wantKind: "protocol"},
		{name: "empty line", in: "\r\n", wantKind: "protocol"},
		{name: "eof before reply", in: "", wantErr: io.EOF},
		{name: "eof mid line", in: "220 hel", wantErr: io.ErrUnexpectedEOF},
		{name: "eof mid reply", in: "250-a\r\n", want: Reply{Code: 250, Lines: []string{"a"}}, wantErr: io.EOF},
		{name: "line too long", in: "250 " + strings.Repeat("a", maxLineLength) + "\r\n", wantErr: errLineTooLong},
		{name: "line at limit", in: "250 " + strings.Repeat("a", maxLineLength-6) + "\r\n",
			want: Reply{Code: 250, Lines: []string{strings.Repeat("a", maxLineLength-6)}}, longest: maxLineLength},
		{name: "too many lines", in: strings.Repeat("250-x\r\n", maxReplyLines+10), wantErr: errTooManyLines, wantLines: maxReplyLines},
		{name: "max lines", in: strings.Repeat("250-x\r\n", maxReplyLines-1) + "250 x\r\n", wantLines: maxReplyLines},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			used := 0
			rep, notes, err := newReplyReader(strings.NewReader(tt.in), &used).read()
			switch {
			case tt.wantKind == "protocol":
				var pe *protocolError
				if !errors.As(err, &pe) {
					t.Fatalf("err = %v, want protocol error", err)
				}
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
			case err != nil:
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantLines > 0 {
				if len(rep.Lines) != tt.wantLines {
					t.Fatalf("got %d lines, want %d", len(rep.Lines), tt.wantLines)
				}
				return
			}
			if tt.want.Lines != nil && !reflect.DeepEqual(rep, tt.want) {
				t.Errorf("reply = %#v, want %#v", rep, tt.want)
			}
			if notes.bareLF != tt.wantBare {
				t.Errorf("bareLF = %v, want %v", notes.bareLF, tt.wantBare)
			}
			if tt.longest > 0 && notes.longestLine != tt.longest {
				t.Errorf("longestLine = %d, want %d", notes.longestLine, tt.longest)
			}
		})
	}
}

func TestReadReplySessionBudget(t *testing.T) {
	used := 0
	line := "250-" + strings.Repeat("x", 1000) + "\r\n"
	in := strings.Repeat(strings.Repeat(line, 60)+"250 end\r\n", 2)
	rr := newReplyReader(strings.NewReader(in), &used)
	if _, _, err := rr.read(); err != nil {
		t.Fatalf("first reply: %v", err)
	}
	if _, _, err := rr.read(); !errors.Is(err, errSessionTooLarge) {
		t.Fatalf("second reply err = %v, want %v", err, errSessionTooLarge)
	}
}

func TestReadReplySequential(t *testing.T) {
	used := 0
	rr := newReplyReader(strings.NewReader("220 hi\r\n250-a\r\n250 b\r\n221 bye\r\n"), &used)
	for _, want := range []int{220, 250, 221} {
		rep, _, err := rr.read()
		if err != nil || rep.Code != want {
			t.Fatalf("got %d, %v; want %d", rep.Code, err, want)
		}
	}
	if rr.buffered() != 0 {
		t.Fatalf("buffered = %d, want 0", rr.buffered())
	}
}

func FuzzReadReply(f *testing.F) {
	for _, s := range []string{
		"220 mx ESMTP\r\n", "250-a\r\n250 b\r\n", "250\r\n", "550 5.7.1 no\r\n",
		"250-a\r\n251 b\r\n", "\r\n", "2", "250 x\n", strings.Repeat("250-x\r\n", 200),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		used := 0
		rep, notes, err := newReplyReader(strings.NewReader(string(in)), &used).read()
		if len(rep.Lines) > maxReplyLines {
			t.Fatalf("%d lines exceeds limit", len(rep.Lines))
		}
		if notes.longestLine > maxLineLength {
			t.Fatalf("line of %d bytes exceeds limit", notes.longestLine)
		}
		if used > len(in) {
			t.Fatalf("used %d of %d bytes", used, len(in))
		}
		if err == nil {
			if rep.Code < 200 || rep.Code > 559 || len(rep.Lines) == 0 {
				t.Fatalf("invalid reply accepted: %#v", rep)
			}
			if rep.Enhanced != "" && (rep.Enhanced[0] != byte('0'+rep.Code/100) || !strings.HasPrefix(rep.Lines[0], rep.Enhanced)) {
				t.Fatalf("enhanced code %q inconsistent with %#v", rep.Enhanced, rep)
			}
		}
	})
}

func TestParseExtensions(t *testing.T) {
	rep := Reply{Code: 250, Lines: []string{"mx.test greets you", "size 1000", "AUTH plain LOGIN", "X-UNKNOWN a  b", "", "PIPELINING", "SIZE 2000"}}
	ext := parseExtensions(rep)
	want := []Extension{
		{Keyword: "SIZE", Params: []string{"1000"}},
		{Keyword: "AUTH", Params: []string{"plain", "LOGIN"}},
		{Keyword: "X-UNKNOWN", Params: []string{"a", "b"}},
		{Keyword: "PIPELINING"},
		{Keyword: "SIZE", Params: []string{"2000"}},
	}
	if !reflect.DeepEqual(ext.List, want) {
		t.Fatalf("List = %#v\nwant %#v", ext.List, want)
	}
	if !ext.Has("pipelining") || ext.Has("STARTTLS") {
		t.Error("Has is not case-insensitive or reports absent keyword")
	}
	if n, ok := ext.Size(); !ok || n != 1000 {
		t.Errorf("Size = %d, %v; want first SIZE 1000", n, ok)
	}
	if got := ext.AuthMechanisms(); !reflect.DeepEqual(got, []string{"PLAIN", "LOGIN"}) {
		t.Errorf("AuthMechanisms = %v", got)
	}
	var nilExt *Extensions
	if nilExt.Has("SIZE") || nilExt.AuthMechanisms() != nil {
		t.Error("nil Extensions must report nothing")
	}
}

func TestExtensionsSize(t *testing.T) {
	tests := []struct {
		params []string
		want   int64
		ok     bool
	}{
		{nil, 0, true},
		{[]string{"0"}, 0, true},
		{[]string{"35882577"}, 35882577, true},
		{[]string{"-1"}, 0, false},
		{[]string{"10MB"}, 0, false},
		{[]string{"99999999999999999999999"}, 0, false},
	}
	for _, tt := range tests {
		ext := &Extensions{List: []Extension{{Keyword: "SIZE", Params: tt.params}}}
		if got, ok := ext.Size(); got != tt.want || ok != tt.ok {
			t.Errorf("Size(%v) = %d, %v; want %d, %v", tt.params, got, ok, tt.want, tt.ok)
		}
	}
	if _, ok := (&Extensions{}).Size(); ok {
		t.Error("Size without SIZE must report false")
	}
}

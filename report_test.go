package smtpcheck

import (
	"reflect"
	"testing"
)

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

package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestAddressListCommentRule(t *testing.T) {
	if got := formatDynComment("API.Pionex.com.", "wildcard:*.pionex.com"); got != "awg-ctl:dyn:api.pionex.com | rule=wildcard:*.pionex.com" {
		t.Fatalf("unexpected comment: %q", got)
	}
	if got := formatDynComment("example.com", ""); got != "awg-ctl:dyn:example.com | rule=unknown" {
		t.Fatalf("unexpected unknown rule: %q", got)
	}
	long := formatCommentRule(strings.Repeat("ё", 100) + "\n")
	if !utf8.ValidString(long) || !strings.HasSuffix(long, "...") || strings.ContainsAny(long, "\r\n") {
		t.Fatalf("invalid truncated rule: %q", long)
	}
}

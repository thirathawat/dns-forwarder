package dnsmsg

import (
	"strings"
	"testing"
)

func TestParseName(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	longest := strings.Repeat(label63+".", 3) + strings.Repeat("a", 61)
	tests := map[string]Name{
		"nas":       "\x03nas\x00",
		"NAS.Home.": "\x03nas\x04home\x00",
		longest:     Name(strings.Repeat("\x3f"+label63, 3) + "\x3d" + strings.Repeat("a", 61) + "\x00"),
	}
	for input, want := range tests {
		if got, err := ParseName(input); err != nil || got != want {
			t.Errorf("ParseName(%q) = %q, %v, want %q", input, got, err, want)
		}
	}
}

func TestParseNameRejectsInvalidName(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	for name, input := range map[string]string{
		"empty":         "",
		"root":          ".",
		"empty label":   "nas..home",
		"64-byte label": label63 + "a",
		"256-byte name": strings.Repeat(label63+".", 3) + strings.Repeat("a", 62),
	} {
		if got, err := ParseName(input); err == nil {
			t.Errorf("ParseName(%s) = %q, want an error", name, got)
		}
	}
}

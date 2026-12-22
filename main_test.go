package main

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	tests := map[string]struct {
		args []string
		want config
	}{
		"defaults": {
			args: []string{"-upstream", "192.0.2.1:53"},
			want: config{listen: "127.0.0.1:1053", upstream: netip.MustParseAddrPort("192.0.2.1:53")},
		},
		"all settings": {
			args: []string{"-listen", "[::1]:5300", "-upstream", "[2001:db8::1]:53", "-hosts", "home.hosts"},
			want: config{listen: "[::1]:5300", upstream: netip.MustParseAddrPort("[2001:db8::1]:53"), hosts: "home.hosts"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := parseConfig(tt.args, io.Discard)
			if err != nil {
				t.Fatalf("parseConfig(%q) error = %v", tt.args, err)
			}
			if got != tt.want {
				t.Errorf("parseConfig(%q) = %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}
}

func TestParseConfigRejectsInvalidArguments(t *testing.T) {
	tests := map[string][]string{
		"missing upstream":      {},
		"unknown flag":          {"-unknown"},
		"upstream host name":    {"-upstream", "dns.example:53"},
		"upstream without port": {"-upstream", "192.0.2.1"},
		"extra argument":        {"-upstream", "192.0.2.1:53", "extra"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			var output strings.Builder
			if got, err := parseConfig(args, &output); err == nil {
				t.Errorf("parseConfig(%q) = %+v, want an error", args, got)
			}
			if output.Len() > 0 {
				t.Errorf("parseConfig(%q) printed %q, want only the returned error", args, output.String())
			}
		})
	}
}

func TestParseConfigReportsHelp(t *testing.T) {
	var output strings.Builder
	if _, err := parseConfig([]string{"-h"}, &output); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("parseConfig(-h) error = %v, want %v", err, flag.ErrHelp)
	}
	if !strings.Contains(output.String(), "-upstream") {
		t.Errorf("parseConfig(-h) printed %q, want the flags", output.String())
	}
}

// Command dns-forwarder answers DNS queries by relaying them to an upstream server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/thirathawat/dns-forwarder/internal/resolver"
	"github.com/thirathawat/dns-forwarder/internal/server"
)

type config struct {
	listen   string
	upstream netip.AddrPort
}

func main() {
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dns-forwarder:", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("stop", "error", err)
		os.Exit(1)
	}
}

// parseConfig reads command-line arguments and writes the usage to output if they ask for help.
func parseConfig(args []string, output io.Writer) (config, error) {
	var cfg config
	flags := flag.NewFlagSet("dns-forwarder", flag.ContinueOnError)
	// The caller reports errors, so only a request for help prints here.
	flags.SetOutput(io.Discard)
	flags.StringVar(&cfg.listen, "listen", "127.0.0.1:1053", "answer queries on this `host:port`")
	flags.TextVar(&cfg.upstream, "upstream", netip.AddrPort{}, "relay queries to the DNS server at this `ip:port` (required)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(output)
			flags.Usage()
		}
		return config{}, err
	}
	if flags.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if !cfg.upstream.IsValid() {
		return config{}, errors.New("-upstream is required")
	}
	return cfg, nil
}

// run serves DNS until ctx is canceled.
func run(ctx context.Context, cfg config, logger *slog.Logger) error {
	conn, err := net.ListenPacket("udp", cfg.listen)
	if err != nil {
		return err
	}
	defer conn.Close()

	logger.Info("serve DNS", "address", conn.LocalAddr().String(), "upstream", cfg.upstream.String())
	return server.New(resolver.NewUpstream(cfg.upstream), logger).ServeUDP(ctx, conn)
}

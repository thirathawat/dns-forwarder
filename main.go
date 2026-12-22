// Command dns-forwarder answers DNS queries from a hosts file or by relaying them to an upstream server.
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

// cacheCapacity is the number of replies to remember.
const cacheCapacity = 10_000

type config struct {
	listen   string
	upstream netip.AddrPort
	hosts    string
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
	flags.StringVar(&cfg.hosts, "hosts", "", "answer for the names in this hosts `file`")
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

// run listens on UDP and TCP and serves DNS until ctx is canceled or one of them fails.
func run(ctx context.Context, cfg config, logger *slog.Logger) error {
	dnsResolver, err := newResolver(cfg)
	if err != nil {
		return err
	}
	conn, err := net.ListenPacket("udp", cfg.listen)
	if err != nil {
		return err
	}
	defer conn.Close()
	// If cfg.listen has port 0, both transports must share the port that UDP got.
	addr := conn.LocalAddr().String()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	logger.Info("serve DNS", "address", addr, "upstream", cfg.upstream.String())

	return serve(ctx, server.New(dnsResolver, logger), conn.(*net.UDPConn), listener)
}

// serve runs dns on both transports until ctx is canceled or one of them fails, and then stops both.
func serve(ctx context.Context, dns *server.Server, conn *net.UDPConn, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan error, 2)
	go func() { stopped <- dns.ServeUDP(ctx, conn) }()
	go func() { stopped <- dns.ServeTCP(ctx, listener) }()
	err := <-stopped
	cancel()
	return errors.Join(err, <-stopped)
}

func newResolver(cfg config) (resolver.Resolver, error) {
	cache := resolver.NewCache(resolver.NewUpstream(cfg.upstream), cacheCapacity)
	if cfg.hosts == "" {
		return cache, nil
	}
	file, err := os.ReadFile(cfg.hosts)
	if err != nil {
		return nil, err
	}
	hosts, err := resolver.NewHosts(string(file), cache)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cfg.hosts, err)
	}
	return hosts, nil
}

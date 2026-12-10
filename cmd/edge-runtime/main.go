package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zhangjunzhao/go-edge-runtime/internal/eszip"
	edge "github.com/zhangjunzhao/go-edge-runtime/internal/runtime"
)

const version = "0.1.0-dev"

type repeatedStrings []string

func (s *repeatedStrings) String() string         { return strings.Join(*s, ",") }
func (s *repeatedStrings) Set(value string) error { *s = append(*s, value); return nil }

func main() {
	if err := run(os.Args[1:]); err != nil {
		var signal *signalExit
		if errors.As(err, &signal) {
			os.Exit(int(signal.code))
		}
		slog.Error("runtime failed", "error", err)
		os.Exit(1)
	}
}
func env(k, f string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return f
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "__engine-build-attestation" {
		data, err := edge.EngineBuildAttestation()
		if err != nil {
			return err
		}
		data = append(data, '\n')
		_, err = os.Stdout.Write(data)
		return err
	}
	args, logging, err := parseGlobalOptions(args)
	if err != nil {
		return err
	}
	slog.SetDefault(logging.logger(os.Stderr))
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println("go-edge-runtime start --main-service <directory> [options]\nJavaScript/TypeScript/WASM execution: Deno/V8 2.1.4\nGlobal options: --verbose/-v, --quiet/-q, --log-source\nUse start --help for supported options.")
		return nil
	}
	if args[0] == "--version" || args[0] == "version" {
		fmt.Println("go-edge-runtime " + version + "\nengine deno 2.1.4 (external)")
		return nil
	}
	if args[0] == "bundle" {
		return bundle(args[1:])
	}
	if args[0] == "unbundle" {
		return unbundle(args[1:])
	}
	if args[0] != "start" {
		return fmt.Errorf("unsupported command %q", args[0])
	}
	c, err := parseStart(args[1:])
	if err == flag.ErrHelp {
		return nil
	}
	if err != nil {
		return err
	}
	m, err := edge.NewManager(c)
	if err != nil {
		return err
	}
	ctx, force, exitResult, stop := shutdownSignals()
	defer stop()
	var shutdownDeadline time.Time
	defer func() {
		if shutdownDeadline.IsZero() {
			shutdownDeadline = time.Now().Add(c.GracefulExit)
		}
		ctx, cancel := context.WithDeadline(force, shutdownDeadline)
		defer cancel()
		m.Close(ctx)
	}()
	boot, cancel := context.WithTimeout(ctx, c.RequestWait)
	defer cancel()
	if err = m.Start(boot); err != nil {
		return exitResult(err)
	}
	stopDiagnostics, err := startHostDiagnostics(ctx)
	if err != nil {
		return exitResult(err)
	}
	defer stopDiagnostics()
	connections := newConnections()
	var servers []*publicServer
	var listeners []net.Listener
	defer func() {
		connections.stopAccept()
		for _, listener := range listeners {
			_ = listener.Close()
		}
		connections.closeAll()
		for _, server := range servers {
			_ = server.Close()
		}
	}()
	serverErrors := make(chan error, 2)
	startPublic := func(port string, certificate *tls.Certificate) error {
		server := &publicServer{Server: http.Server{Addr: net.JoinHostPort(c.IP, port), ReadTimeout: c.RequestRead, ReadHeaderTimeout: c.RequestRead, ConnContext: publicConnContext(c.TCPNoDelay)}}
		if certificate != nil {
			server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*certificate}, MinVersion: tls.VersionTLS12}
		}
		if err := server.configureProtocol(m); err != nil {
			return err
		}
		raw, err := net.Listen("tcp", server.Addr)
		if err != nil {
			return err
		}
		var listener net.Listener = &trackingListener{Listener: raw, owner: connections}
		if certificate != nil {
			listener = newHandshakeListener(raw, server.TLSConfig, connections, 10*time.Second)
		}
		servers = append(servers, server)
		listeners = append(listeners, listener)
		go func() {
			slog.Debug("edge runtime listening", "address", server.Addr, "policy", c.Policy)
			serverErrors <- server.Serve(listener)
		}()
		return nil
	}
	if err := startPublic(c.Port, nil); err != nil {
		return exitResult(err)
	}
	if c.TLSPort != "" {
		certificate, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return exitResult(err)
		}
		if err := startPublic(c.TLSPort, &certificate); err != nil {
			return exitResult(err)
		}
	}
	var shutdownError error
	select {
	case <-ctx.Done():
		var signal *signalExit
		if errors.As(exitResult(nil), &signal) {
			if signal.code == 0 {
				slog.Info("interrupt signal received")
			} else {
				slog.Info("shutdown signal received", "signal", signal.code)
			}
		}
	case <-m.Done():
		shutdownError = errors.New("main worker has been destroyed")
	case err = <-serverErrors:
		if err != http.ErrServerClosed {
			return exitResult(err)
		}
	}
	grace := c.GracefulExit
	if shutdownError != nil {
		grace = 0 // Native aborts serving immediately if the main worker disappears.
	}
	var signal *signalExit
	if errors.As(exitResult(nil), &signal) && signal.code == 0 {
		grace = 0 // Native SIGINT bypasses graceful draining.
	}
	// Public requests and worker/event draining share one shutdown deadline.
	shutdownDeadline = time.Now().Add(grace)
	shutdown, cancelShutdown := context.WithDeadline(force, shutdownDeadline)
	defer cancelShutdown()
	extension := c.GracefulKeepalive
	if grace == 0 {
		extension = 0
	}
	_ = drainPublic(shutdown, servers, listeners, connections, extension)

	return exitResult(shutdownError)
}

func bundle(args []string) error {
	if err := rejectSwitchValues(args); err != nil {
		return err
	}
	f := flag.NewFlagSet("bundle", flag.ContinueOnError)
	o := eszip.BundleOptions{}
	f.StringVar(&o.Entrypoint, "entrypoint", "", "Entrypoint module")
	f.StringVar(&o.Deno, "deno", env("DENO_BIN", "deno"), "Deno graph resolver executable")
	f.StringVar(&o.ImportMap, "import-map", "", "Import map file")
	f.StringVar(&o.Checksum, "checksum", env("EDGE_RUNTIME_BUNDLE_CHECKSUM", "no-checksum"), "no-checksum, sha256 or xx-hash3")
	f.BoolVar(&o.Reload, "disable-module-cache", false, "Reload dependencies")
	f.Var((*repeatedStrings)(&o.StaticPatterns), "static", "Glob pattern for static resources; may be repeated")
	output := f.String("output", "bin.eszip", "Output ESZIP path")
	timeout := f.Uint64("timeout", 0, "Optional timeout in seconds (unlimited when omitted)")
	decorator := f.String("decorator", "", "Deprecated decorator setting; use deno.json")
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(f.Args(), " "))
	}
	if o.Entrypoint == "" {
		return fmt.Errorf("--entrypoint is required")
	}
	var timeoutSet, decoratorSet bool
	f.Visit(func(option *flag.Flag) {
		timeoutSet = timeoutSet || option.Name == "timeout"
		decoratorSet = decoratorSet || option.Name == "decorator"
	})
	if decoratorSet {
		if *decorator != "tc39" && *decorator != "typescript" && *decorator != "typescript_with_metadata" {
			return fmt.Errorf("invalid decorator %q", *decorator)
		}
		slog.Warn("Specifying decorator through flags is no longer supported. Please use deno.json instead.")
	}
	ctx := context.Background()
	if timeoutSet && *timeout == 0 {
		// Native's cooperative timeout polls the bundler before the timer:
		// local graph work can finish even with zero seconds. Let the independent
		// compiler complete local work, but prevent remote/npm resolution that
		// would require asynchronous fetching. Cached remote/workspace boundary
		// equivalence remains separate from this local graph contract.
		o.LocalOnly = true
	} else if timeoutSet {
		if *timeout > uint64(1<<63-1)/uint64(time.Second) {
			return fmt.Errorf("bundle timeout exceeds supported duration")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(*timeout)*time.Second)
		defer cancel()
	}
	archive, err := eszip.Bundle(ctx, o)
	if err != nil {
		return err
	}
	data, err := archive.Marshal()
	if err != nil {
		return err
	}
	if *output == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(*output, data, 0644)
}
func unbundle(args []string) error {
	f := flag.NewFlagSet("unbundle", flag.ContinueOnError)
	input := f.String("eszip", "", "Input ESZIP path")
	output := f.String("output", "./", "Output directory (existing files may be overwritten)")
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(f.Args(), " "))
	}
	if *input == "" {
		return fmt.Errorf("--eszip is required")
	}
	data, err := os.ReadFile(*input)
	if err != nil {
		return err
	}
	archive, err := eszip.Parse(data)
	if err != nil {
		return err
	}
	if err := archive.Unbundle(*output); err != nil {
		return err
	}
	fmt.Printf("Eszip extracted successfully inside path %s\n", *output)
	return nil
}

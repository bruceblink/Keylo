package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type options struct {
	socket      string
	trustDomain string
	spiffeID    string
	outputDir   string
	eventLog    string
}

type eventWriter struct {
	mu   sync.Mutex
	file *os.File
	seq  uint64
}

type watcher struct {
	id        spiffeid.ID
	trust     spiffeid.TrustDomain
	outputDir string
	events    *eventWriter
	updates   uint64
	cancel    context.CancelFunc
	failed    atomic.Bool
}

type fixedBackoff struct {
	delay time.Duration
}

type fixedBackoffStrategy struct {
	delay time.Duration
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "stream client failed:", err)
		os.Exit(1)
	}
}

func run() error {
	config, err := parseOptions(os.Args[1:])
	if err != nil {
		return err
	}
	if err := os.MkdirAll(config.outputDir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	if err := os.Chmod(config.outputDir, 0o700); err != nil {
		return fmt.Errorf("protect output directory: %w", err)
	}
	log, err := os.OpenFile(config.eventLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open event log: %w", err)
	}
	defer log.Close()

	trustDomain, err := spiffeid.TrustDomainFromString(config.trustDomain)
	if err != nil {
		return fmt.Errorf("parse trust domain: %w", err)
	}
	id, err := spiffeid.FromString(config.spiffeID)
	if err != nil {
		return fmt.Errorf("parse workload SPIFFE ID: %w", err)
	}
	if id.TrustDomain() != trustDomain {
		return fmt.Errorf("workload SPIFFE ID and trust domain do not match")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	events := &eventWriter{file: log}
	client, err := workloadapi.New(ctx,
		workloadapi.WithAddr("unix://"+config.socket),
		workloadapi.WithBackoffStrategy(fixedBackoffStrategy{delay: 500 * time.Millisecond}),
	)
	if err != nil {
		return fmt.Errorf("connect Workload API client: %w", err)
	}
	defer client.Close()

	streamWatcher := &watcher{
		id:        id,
		trust:     trustDomain,
		outputDir: config.outputDir,
		events:    events,
		cancel:    cancel,
	}
	err = client.WatchX509Context(ctx, streamWatcher)
	if streamWatcher.failed.Load() {
		return fmt.Errorf("X.509 context stream validation failed")
	}
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("X.509 context stream stopped: %w", err)
}

func parseOptions(args []string) (options, error) {
	config := options{}
	flags := flag.NewFlagSet("spire-workloadapi-stream", flag.ContinueOnError)
	flags.StringVar(&config.socket, "socket", "", "SPIRE Agent Workload API socket path")
	flags.StringVar(&config.trustDomain, "trust-domain", "", "expected SPIFFE trust domain")
	flags.StringVar(&config.spiffeID, "spiffe-id", "", "expected workload SPIFFE ID")
	flags.StringVar(&config.outputDir, "output-dir", "", "private directory for stream snapshots")
	flags.StringVar(&config.eventLog, "event-log", "", "event log path")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 || config.socket == "" || config.trustDomain == "" || config.spiffeID == "" || config.outputDir == "" || config.eventLog == "" {
		return options{}, fmt.Errorf("socket, trust domain, SPIFFE ID, output directory, and event log are required")
	}
	return config, nil
}

func (w *watcher) OnX509ContextUpdate(ctx *workloadapi.X509Context) {
	svid, err := findSVID(ctx.SVIDs, w.id)
	if err != nil {
		w.fail("expected_svid_missing")
		return
	}
	bundle, ok := ctx.Bundles.Get(w.trust)
	if !ok {
		w.fail("expected_trust_bundle_missing")
		return
	}
	verifiedID, _, err := x509svid.Verify(svid.Certificates, ctx.Bundles)
	if err != nil || verifiedID != w.id {
		w.fail("current_svid_chain_invalid")
		return
	}
	certificatePEM, privateKeyPEM, err := svid.Marshal()
	if err != nil {
		w.fail("svid_marshal_failed")
		return
	}
	bundlePEM, err := bundle.Marshal()
	if err != nil {
		w.fail("bundle_marshal_failed")
		return
	}
	leaf := svid.Certificates[0]
	leafDigest := sha256.Sum256(leaf.Raw)
	bundleDigest := sha256.Sum256(bundlePEM)
	w.updates++
	snapshotPath, err := writeSnapshot(w.outputDir, w.updates, certificatePEM, privateKeyPEM, bundlePEM)
	if err != nil {
		w.fail("snapshot_write_failed")
		return
	}
	w.events.write("UPDATE update=%d trust_domain=%s spiffe_id=%s serial=%s leaf_sha256=%x bundle_sha256=%x bundle_authorities=%d not_after=%s snapshot=%s",
		w.updates,
		w.trust.String(),
		w.id.String(),
		leaf.SerialNumber.Text(16),
		leafDigest,
		bundleDigest,
		len(bundle.X509Authorities()),
		leaf.NotAfter.UTC().Format(time.RFC3339),
		snapshotPath,
	)
}

func (w *watcher) OnX509ContextWatchError(err error) {
	if status.Code(err) == codes.Canceled {
		return
	}
	w.events.write("WATCH_ERROR grpc_code=%s detail=%s", status.Code(err).String(), safeErrorDetail(err))
}

func safeErrorDetail(err error) string {
	detail := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return '_'
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, err.Error())
	if len(detail) > 160 {
		return detail[:160]
	}
	return detail
}

func (w *watcher) fail(reason string) {
	w.failed.Store(true)
	w.events.write("FATAL reason=%s", reason)
	w.cancel()
}

func (e *eventWriter) write(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seq++
	line := fmt.Sprintf("event=%d %s\n", e.seq, fmt.Sprintf(format, args...))
	_, _ = e.file.WriteString(line)
	_ = e.file.Sync()
	_, _ = fmt.Fprint(os.Stdout, line)
}

func findSVID(svids []*x509svid.SVID, expected spiffeid.ID) (*x509svid.SVID, error) {
	for _, svid := range svids {
		if svid.ID == expected {
			return svid, nil
		}
	}
	return nil, fmt.Errorf("expected SPIFFE ID was not returned")
}

func writeSnapshot(root string, sequence uint64, certPEM, keyPEM, bundlePEM []byte) (string, error) {
	snapshotRoot := filepath.Join(root, "snapshots")
	if err := os.MkdirAll(snapshotRoot, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%06d", sequence)
	path := filepath.Join(snapshotRoot, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		return "", err
	}
	for filename, content := range map[string][]byte{
		"svid.pem":   certPEM,
		"svid.key":   keyPEM,
		"bundle.pem": bundlePEM,
	} {
		if err := os.WriteFile(filepath.Join(path, filename), content, 0o600); err != nil {
			return "", err
		}
	}
	link := filepath.Join(root, "current.next")
	current := filepath.Join(root, "current")
	_ = os.Remove(link)
	if err := os.Symlink(filepath.Join("snapshots", name), link); err != nil {
		return "", err
	}
	if err := os.Rename(link, current); err != nil {
		return "", err
	}
	return path, nil
}

func (s fixedBackoffStrategy) NewBackoff() workloadapi.Backoff {
	return &fixedBackoff{delay: s.delay}
}

func (b *fixedBackoff) Next() time.Duration {
	return b.delay
}

func (b *fixedBackoff) Reset() {}

var _ workloadapi.X509ContextWatcher = (*watcher)(nil)
var _ workloadapi.BackoffStrategy = fixedBackoffStrategy{}
var _ x509bundle.Source = (*x509bundle.Bundle)(nil)

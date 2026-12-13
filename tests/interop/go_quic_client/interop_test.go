package interop

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	defaultALPN = "spark-quic"
	echoPrefix  = "QUIC ECHO: "
)

func serverAddrV4() string {
	if v := os.Getenv("SPARK_QUIC_ADDR_V4"); v != "" {
		return v
	}
	return "127.0.0.1:4433"
}

func serverAddrV6() string {
	if v := os.Getenv("SPARK_QUIC_ADDR_V6"); v != "" {
		return v
	}
	return "[::1]:4433"
}

func loadCertPool(t *testing.T) *x509.CertPool {
	t.Helper()
	pemPath := filepath.Join("..", "server_cert.pem")
	pemBytes, err := os.ReadFile(pemPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", pemPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatalf("failed to parse PEM certificate from %s", pemPath)
	}
	return pool
}

func makeTLSConfig(t *testing.T, alpn string) *tls.Config {
	t.Helper()
	return &tls.Config{
		RootCAs:          loadCertPool(t),
		ServerName:       "localhost",
		NextProtos:       []string{alpn},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
}

func makeQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       15 * time.Second,
	}
}

func dialSpark(t *testing.T, addr string) quic.Connection {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, makeTLSConfig(t, defaultALPN), makeQUICConfig())
	if err != nil {
		t.Fatalf("quic.DialAddr(%s) failed: %v", addr, err)
	}
	return conn
}

func roundTripStream(t *testing.T, conn quic.Connection, payload []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync failed: %v", err)
	}
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("stream.Write failed: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close (FIN) failed: %v", err)
	}

	reply, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("io.ReadAll failed: %v", err)
	}
	return reply
}

func TestHandshakeAndCertificateValidationIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	cs := conn.ConnectionState().TLS
	if !cs.HandshakeComplete {
		t.Fatalf("expected HandshakeComplete=true")
	}
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x%x), got 0x%x", tls.VersionTLS13, cs.Version)
	}
	if cs.CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
		t.Fatalf("expected TLS_AES_128_GCM_SHA256 (0x%x), got 0x%x", tls.TLS_AES_128_GCM_SHA256, cs.CipherSuite)
	}
	if cs.NegotiatedProtocol != defaultALPN {
		t.Fatalf("expected ALPN %q, got %q", defaultALPN, cs.NegotiatedProtocol)
	}
	if len(cs.PeerCertificates) != 1 || cs.PeerCertificates[0].Subject.CommonName != "localhost" {
		t.Fatalf("unexpected peer certificate chain: %+v", cs.PeerCertificates)
	}
}

func TestSingleStreamEchoIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	msg := []byte("Hello from quic-go to SPARK Platinum QUIC v1!")
	got := roundTripStream(t, conn, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestSequentialMultipleStreamsIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	for i := 0; i < 10; i++ {
		msg := []byte(fmt.Sprintf("quic-go sequential stream #%02d", i))
		got := roundTripStream(t, conn, msg)
		want := append([]byte(echoPrefix), msg...)
		if !bytes.Equal(got, want) {
			t.Fatalf("stream #%d mismatch: got %q, want %q", i, got, want)
		}
	}
}

func TestConcurrentStreamsIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	const numStreams = 8
	var wg sync.WaitGroup
	errs := make(chan error, numStreams)

	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				errs <- fmt.Errorf("stream %d open: %w", id, err)
				return
			}
			msg := []byte(fmt.Sprintf("concurrent-stream-payload-%02d", id))
			if _, err := stream.Write(msg); err != nil {
				errs <- fmt.Errorf("stream %d write: %w", id, err)
				return
			}
			if err := stream.Close(); err != nil {
				errs <- fmt.Errorf("stream %d close: %w", id, err)
				return
			}
			got, err := io.ReadAll(stream)
			if err != nil {
				errs <- fmt.Errorf("stream %d read: %w", id, err)
				return
			}
			want := append([]byte(echoPrefix), msg...)
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("stream %d mismatch: got %q, want %q", id, got, want)
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestVariedPayloadSizesIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	sizes := []int{1, 16, 128, 512, 1000}
	for _, sz := range sizes {
		msg := bytes.Repeat([]byte("A"), sz)
		for i := range msg {
			msg[i] = byte('a' + (i % 26))
		}
		got := roundTripStream(t, conn, msg)
		want := append([]byte(echoPrefix), msg...)
		if !bytes.Equal(got, want) {
			t.Fatalf("size %d mismatch: got len=%d, want len=%d", sz, len(got), len(want))
		}
	}
}

func TestBinaryPayloadPreservationIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	msg := make([]byte, 256)
	for i := 0; i < 256; i++ {
		msg[i] = byte(i)
	}
	got := roundTripStream(t, conn, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("binary 0x00..0xFF payload mismatch (got len=%d, want len=%d)", len(got), len(want))
	}
}

func TestMultipleSequentialConnectionsIPv4(t *testing.T) {
	for i := 0; i < 5; i++ {
		conn := dialSpark(t, serverAddrV4())
		msg := []byte(fmt.Sprintf("sequential-connection-%d", i))
		got := roundTripStream(t, conn, msg)
		want := append([]byte(echoPrefix), msg...)
		if !bytes.Equal(got, want) {
			conn.CloseWithError(1, "mismatch")
			t.Fatalf("conn %d mismatch: got %q, want %q", i, got, want)
		}
		conn.CloseWithError(0, "done")
	}
}

func TestConcurrentConnectionsIPv4(t *testing.T) {
	const numConns = 4
	var wg sync.WaitGroup
	errs := make(chan error, numConns)

	for i := 0; i < numConns; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := quic.DialAddr(ctx, serverAddrV4(), makeTLSConfig(t, defaultALPN), makeQUICConfig())
			if err != nil {
				errs <- fmt.Errorf("conn %d dial: %w", id, err)
				return
			}
			defer conn.CloseWithError(0, "done")
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				errs <- fmt.Errorf("conn %d open: %w", id, err)
				return
			}
			msg := []byte(fmt.Sprintf("concurrent-conn-%d", id))
			if _, err := stream.Write(msg); err != nil {
				errs <- fmt.Errorf("conn %d write: %w", id, err)
				return
			}
			_ = stream.Close()
			got, err := io.ReadAll(stream)
			if err != nil {
				errs <- fmt.Errorf("conn %d read: %w", id, err)
				return
			}
			want := append([]byte(echoPrefix), msg...)
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("conn %d mismatch: got %q, want %q", id, got, want)
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestWrongALPNRejectedIPv4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, serverAddrV4(), makeTLSConfig(t, "wrong-alpn"), makeQUICConfig())
	if err == nil {
		conn.CloseWithError(0, "unexpected")
		t.Fatalf("expected handshake failure for mismatched ALPN, but succeeded")
	}
	t.Logf("wrong ALPN rejected as expected: %v", err)
}

func TestUntrustedCertRejectedIPv4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	tlsCfg := &tls.Config{
		RootCAs:          x509.NewCertPool(), // empty trust store
		ServerName:       "localhost",
		NextProtos:       []string{defaultALPN},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	conn, err := quic.DialAddr(ctx, serverAddrV4(), tlsCfg, makeQUICConfig())
	if err == nil {
		conn.CloseWithError(0, "unexpected")
		t.Fatalf("expected certificate verification failure with empty RootCAs, but succeeded")
	}
	t.Logf("untrusted cert rejected as expected: %v", err)
}

func TestIPv6HandshakeAndEcho(t *testing.T) {
	if os.Getenv("SPARK_QUIC_TEST_IPV6") != "1" {
		t.Skip("set SPARK_QUIC_TEST_IPV6=1 to run IPv6 interop test")
	}
	conn := dialSpark(t, serverAddrV6())
	defer conn.CloseWithError(0, "done")

	msg := []byte("Hello IPv6 from quic-go!")
	got := roundTripStream(t, conn, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("IPv6 echo mismatch: got %q, want %q", got, want)
	}
}

func TestMultiPacketLargeStreamEchoIPv4(t *testing.T) {
	conn := dialSpark(t, serverAddrV4())
	defer conn.CloseWithError(0, "done")

	for _, sz := range []int{2048, 3500} {
		msg := make([]byte, sz)
		for i := range msg {
			msg[i] = byte('A' + (i % 26))
		}
		got := roundTripStream(t, conn, msg)
		want := append([]byte(echoPrefix), msg...)
		if !bytes.Equal(got, want) {
			t.Fatalf("large multi-packet size %d mismatch: got len=%d, want len=%d", sz, len(got), len(want))
		}
	}
}

// reorderDropPacketConn applies one bounded set of faults to established QUIC traffic.
type reorderDropPacketConn struct {
	net.PacketConn
	reorderAt    int64
	dropAt       int64
	reorderDelay time.Duration
	txShortCount atomic.Int64
	rxShortCount atomic.Int64
	reordered    atomic.Bool
	dropped      atomic.Bool
	mu           sync.Mutex
	heldBuf      []byte
	heldAddr     net.Addr
}

func (c *reorderDropPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 0 && (p[0]&0x80) == 0 {
		n := c.txShortCount.Add(1)
		if n == c.reorderAt {
			c.mu.Lock()
			c.heldBuf = append([]byte(nil), p...)
			c.heldAddr = addr
			c.mu.Unlock()
			return len(p), nil
		}
		if n == c.reorderAt+1 {
			if _, err := c.PacketConn.WriteTo(p, addr); err != nil {
				return 0, err
			}
			c.mu.Lock()
			hb, ha := c.heldBuf, c.heldAddr
			c.heldBuf = nil
			c.mu.Unlock()
			if hb != nil {
				time.Sleep(c.reorderDelay)
				if _, err := c.PacketConn.WriteTo(hb, ha); err != nil {
					return 0, err
				}
				if _, err := c.PacketConn.WriteTo(hb, ha); err != nil {
					return 0, err
				}
				c.reordered.Store(true)
			}
			return len(p), nil
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *reorderDropPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if n > 0 && (p[0]&0x80) == 0 {
			cnt := c.rxShortCount.Add(1)
			if cnt == c.dropAt {
				c.dropped.Store(true)
				continue
			}
		}
		return n, addr, nil
	}
}

func TestLossyAndReorderedUDPInteropIPv4(t *testing.T) {
	for _, seed := range []uint64{17, 41, 103} {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			checkSeededPacketFaults(t, seed)
		})
	}
}

func checkSeededPacketFaults(t *testing.T, seed uint64) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udpConn.Close()
	rng := rand.New(rand.NewPCG(seed, 0))
	wrapped := &reorderDropPacketConn{
		PacketConn:   udpConn,
		reorderAt:    2 + rng.Int64N(3),
		dropAt:       2 + rng.Int64N(3),
		reorderDelay: time.Duration(1+rng.IntN(4)) * time.Millisecond,
	}
	tr := &quic.Transport{Conn: wrapped}
	defer tr.Close()

	raddr, err := net.ResolveUDPAddr("udp4", serverAddrV4())
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, raddr, makeTLSConfig(t, defaultALPN), makeQUICConfig())
	if err != nil {
		t.Fatalf("Dial over lossy/reordered UDP failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	msg := make([]byte, 8192)
	for i := range msg {
		msg[i] = byte('0' + (i % 10))
	}
	got := roundTripStream(t, conn, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("lossy/reordered stream mismatch: got len=%d, want len=%d", len(got), len(want))
	}
	if !wrapped.reordered.Load() || !wrapped.dropped.Load() {
		t.Fatalf("seed did not exercise both directions: reordered=%t dropped=%t", wrapped.reordered.Load(), wrapped.dropped.Load())
	}
	if err := conn.CloseWithError(0, "fault check complete"); err != nil {
		t.Fatal(err)
	}
	recovered := dialSpark(t, serverAddrV4())
	defer recovered.CloseWithError(0, "recovery complete")
	if got := roundTripStream(t, recovered, []byte("recovered")); string(got) != echoPrefix+"recovered" {
		t.Fatalf("new connection after packet faults returned %q", got)
	}
}

func TestECDSAP256HandshakeAndEcho(t *testing.T) {
	if os.Getenv("SPARK_QUIC_TEST_P256") != "1" {
		t.Skip("set SPARK_QUIC_TEST_P256=1 to run ECDSA P-256 WebPKI interop test")
	}
	certPath := filepath.Join("..", "server_p256_cert.pem")
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read server_p256_cert.pem: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatalf("parse server_p256_cert.pem")
	}
	tlsCfg := &tls.Config{
		RootCAs:          pool,
		ServerName:       "localhost",
		NextProtos:       []string{defaultALPN},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, serverAddrV4(), tlsCfg, makeQUICConfig())
	if err != nil {
		t.Fatalf("quic.DialAddr ECDSA P-256 failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	cs := conn.ConnectionState().TLS
	if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("expected verified ECDSA P-256 server certificate, got %+v", cs.PeerCertificates)
	}

	msg := []byte("Hello WebPKI ECDSA P-256 from quic-go!")
	got := roundTripStream(t, conn, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("ECDSA P-256 echo mismatch: got %q, want %q", got, want)
	}
}

func TestQUICv2HandshakeAndEchoIPv4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	qCfg := makeQUICConfig()
	qCfg.Versions = []quic.Version{quic.Version2}
	conn, err := quic.DialAddr(ctx, serverAddrV4(), makeTLSConfig(t, defaultALPN), qCfg)
	if err != nil {
		t.Fatalf("quic.DialAddr QUIC v2 failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	msg := []byte("Hello RFC 9369 QUIC v2 from quic-go!")
	got := roundTripStream(t, conn, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("QUIC v2 echo mismatch: got %q, want %q", got, want)
	}
}

func TestZeroRTTResumptionIPv4(t *testing.T) {
	tlsCfg := makeTLSConfig(t, defaultALPN)
	tlsCfg.ClientSessionCache = tls.NewLRUClientSessionCache(16)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	//  1. Initial 1-RTT connection receives stateless NewSessionTicket (0x04)
	c1, err := quic.DialAddr(ctx, serverAddrV4(), tlsCfg, makeQUICConfig())
	if err != nil {
		t.Fatalf("1-RTT dial failed: %v", err)
	}
	if _, err := roundTripStreamErr(c1, []byte("seed-ticket")); err != nil {
		_ = c1.CloseWithError(0, "err")
		t.Fatalf("seed stream failed: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	_ = c1.CloseWithError(0, "done")

	//  2. Second dial using cached ticket sends 0-RTT early data!
	c2, err := quic.DialAddrEarly(ctx, serverAddrV4(), tlsCfg, makeQUICConfig())
	if err != nil {
		t.Fatalf("DialAddrEarly failed: %v", err)
	}
	defer c2.CloseWithError(0, "done")

	msg := []byte("0-RTT Early Data from quic-go!")
	got := roundTripStream(t, c2, msg)
	want := append([]byte(echoPrefix), msg...)
	if !bytes.Equal(got, want) {
		t.Fatalf("0-RTT echo mismatch: got %q, want %q", got, want)
	}
}

func roundTripStreamErr(conn quic.Connection, payload []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := s.Write(payload); err != nil {
		return nil, err
	}
	if err := s.Close(); err != nil {
		return nil, err
	}
	return io.ReadAll(s)
}

func TestFragmentedHTTP3RequestIPv4(t *testing.T) {
	tlsCfg := makeTLSConfig(t, "h3")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, serverAddrV4(), tlsCfg, makeQUICConfig())
	if err != nil {
		t.Fatalf("H3 dial failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	//  1. Send client HTTP/3 Control Stream (Type 0x00 + empty SETTINGS 0x04,0x00) 1 byte at a time!
	ctrl, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatalf("open uni control stream failed: %v", err)
	}
	ctrlBytes := []byte{0x00, 0x04, 0x00}
	for i := range ctrlBytes {
		if _, err := ctrl.Write(ctrlBytes[i : i+1]); err != nil {
			t.Fatalf("write control byte %d failed: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}

	//  2. Build valid QPACK static-table HTTP/3 HEADERS frame for GET https://localhost/frag-ok
	//     Prefix: 0x00, 0x00
	//     :method GET        = static[17] -> 0xC0 | 17 = 0xD1
	//     :scheme https      = static[23] -> 0xC0 | 23 = 0xD7
	//     :authority "localhost" = literal name_ref static[0] (0x50), len 9, "localhost"
	//     :path "/frag-ok"   = literal name_ref static[1] (0x51), len 8, "/frag-ok"
	qpackBlock := []byte{
		0x00, 0x00,
		0xD1,
		0xD7,
		0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
		0x51, 0x08, '/', 'f', 'r', 'a', 'g', '-', 'o', 'k',
	}
	h3Req := append([]byte{0x01, byte(len(qpackBlock))}, qpackBlock...)

	//  3. Baseline intact request on Stream 0
	s0, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream 0 failed: %v", err)
	}
	if _, err := s0.Write(h3Req); err != nil {
		t.Fatalf("intact write failed: %v", err)
	}
	_ = s0.Close()
	intactResp, err := io.ReadAll(s0)
	if err != nil || !bytes.Contains(intactResp, []byte("ECHO: /frag-ok")) {
		t.Fatalf("intact H3 response failed: err=%v resp=%q", err, intactResp)
	}

	//  4. Identical HTTP/3 request split 1 byte per QUIC STREAM frame across separate datagrams!
	s4, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream 4 failed: %v", err)
	}
	for i := range h3Req {
		if _, err := s4.Write(h3Req[i : i+1]); err != nil {
			t.Fatalf("fragmented write byte %d failed: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := s4.Close(); err != nil {
		t.Fatalf("fragmented close failed: %v", err)
	}
	fragResp, err := io.ReadAll(s4)
	if err != nil {
		t.Fatalf("fragmented H3 read failed: %v", err)
	}
	if !bytes.Equal(fragResp, intactResp) {
		t.Fatalf("fragmented H3 mismatch: got %q, want %q", fragResp, intactResp)
	}

	//  5. Fragmented POST + fragmented DATA frame (1 byte per STREAM frame) on Stream 8
	postQpack := []byte{
		0x00, 0x00,
		0xD4, // :method POST = static[20] -> 0xC0 | 20 = 0xD4
		0xD7, // :scheme https = static[23]
		0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
		0x51, 0x0A, '/', 'f', 'r', 'a', 'g', '-', 'p', 'o', 's', 't',
	}
	postBody := []byte("FRAGMENTED-POST-BODY")
	postReq := append([]byte{0x01, byte(len(postQpack))}, postQpack...)
	postReq = append(postReq, 0x00, byte(len(postBody)))
	postReq = append(postReq, postBody...)

	s8, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream 8 failed: %v", err)
	}
	for i := range postReq {
		if _, err := s8.Write(postReq[i : i+1]); err != nil {
			t.Fatalf("fragmented POST write byte %d failed: %v", i, err)
		}
		time.Sleep(1 * time.Millisecond)
	}
	if err := s8.Close(); err != nil {
		t.Fatalf("fragmented POST close failed: %v", err)
	}
	postResp, err := io.ReadAll(s8)
	if err != nil {
		t.Fatalf("fragmented H3 POST read failed: %v", err)
	}
	//  Decode HTTP/3 response frames (HEADERS 0x01 followed by streamed DATA 0x00 frames)
	var decodedBody []byte
	for pos := 0; pos < len(postResp); {
		if pos+2 > len(postResp) {
			t.Fatalf("truncated H3 frame header at %d in %x", pos, postResp)
		}
		ftype := postResp[pos]
		flen := int(postResp[pos+1])
		pos += 2
		if pos+flen > len(postResp) {
			t.Fatalf("truncated H3 frame payload at %d (len=%d) in %x", pos, flen, postResp)
		}
		if ftype == 0x00 {
			decodedBody = append(decodedBody, postResp[pos:pos+flen]...)
		}
		pos += flen
	}
	if !bytes.Equal(decodedBody, postBody) {
		t.Fatalf("fragmented H3 POST body mismatch: got %q, want %q", decodedBody, postBody)
	}
}

func readQUICVarInt(b []byte) (uint64, int, error) {
	if len(b) < 1 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, nil
}

func appendQUICVarInt(dst []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(dst, byte(v))
	case v < 16384:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	default:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	}
}

func decodeH3DataFrames(raw []byte) ([]byte, error) {
	var out []byte
	for pos := 0; pos < len(raw); {
		ft, n1, err := readQUICVarInt(raw[pos:])
		if err != nil {
			return nil, fmt.Errorf("frame type at %d: %w", pos, err)
		}
		pos += n1
		fl, n2, err := readQUICVarInt(raw[pos:])
		if err != nil {
			return nil, fmt.Errorf("frame len at %d: %w", pos, err)
		}
		pos += n2
		if uint64(len(raw)-pos) < fl {
			return nil, fmt.Errorf("truncated H3 frame payload at %d: need %d have %d", pos, fl, len(raw)-pos)
		}
		if ft == 0x00 {
			out = append(out, raw[pos:pos+int(fl)]...)
		}
		pos += int(fl)
	}
	return out, nil
}

func doRawH3Get(ctx context.Context, conn quic.Connection, path string) ([]byte, error) {
	ctrl, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := ctrl.Write([]byte{0x00, 0x04, 0x00}); err != nil {
		return nil, err
	}
	qpack := []byte{
		0x00, 0x00,
		0xD1, // :method GET
		0xD7, // :scheme https
		0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
		0x51, byte(len(path)),
	}
	qpack = append(qpack, []byte(path)...)
	var req []byte
	req = appendQUICVarInt(req, 0x01)
	req = appendQUICVarInt(req, uint64(len(qpack)))
	req = append(req, qpack...)

	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := s.Write(req); err != nil {
		return nil, err
	}
	if err := s.Close(); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(s)
	if err != nil {
		return nil, err
	}
	return decodeH3DataFrames(raw)
}

func assertTLSHandshakeRejection(t *testing.T, label, addr string, tlsCfg *tls.Config) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, addr, tlsCfg, makeQUICConfig())
	if err == nil {
		_, err = roundTripStreamErr(conn, []byte("mtls-probe"))
		_ = conn.CloseWithError(0, "closed")
	}
	if err == nil {
		t.Fatalf("%s: expected TLS handshake rejection, but connection and 1-RTT stream succeeded!", label)
	}
	var te *quic.TransportError
	if !errors.As(err, &te) {
		t.Fatalf("%s: expected *quic.TransportError (CRYPTO_ERROR), got non-QUIC error: %T: %v", label, err, err)
	}
	if (uint64(te.ErrorCode) & 0xFF00) != 0x0100 {
		t.Fatalf("%s: expected QUIC CRYPTO_ERROR (0x01xx), got code=0x%x err=%v", label, uint64(te.ErrorCode), err)
	}
}

func TestFullchainAndMTLSAndGlobalMetrics(t *testing.T) {
	srvRootPath := os.Getenv("SPARK_SRV_ROOT_CA")
	if srvRootPath == "" {
		t.Skip("skipping mTLS/fullchain suite (SPARK_SRV_ROOT_CA not set)")
	}
	rootPEM, err := os.ReadFile(srvRootPath)
	if err != nil {
		t.Fatalf("read SPARK_SRV_ROOT_CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatalf("parse SPARK_SRV_ROOT_CA PEM")
	}
	addr := serverAddrV4()

	//  1. Unauthenticated client MUST fail with explicit QUIC CRYPTO_ERROR (0x0174)
	unauthCfg := &tls.Config{
		RootCAs:          roots,
		ServerName:       "localhost",
		NextProtos:       []string{defaultALPN},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	assertTLSHandshakeRejection(t, "unauthenticated client", addr, unauthCfg)

	//  2. Client presenting valid CA-signed cert restricted to serverAuth EKU MUST fail with CRYPTO_ERROR
	wrongCert, err := tls.LoadX509KeyPair(
		os.Getenv("SPARK_CLI_WRONG_PURPOSE_CERT"),
		os.Getenv("SPARK_CLI_WRONG_PURPOSE_KEY"),
	)
	if err != nil {
		t.Fatalf("load wrong-purpose client cert: %v", err)
	}
	wrongCfg := &tls.Config{
		RootCAs:          roots,
		Certificates:     []tls.Certificate{wrongCert},
		ServerName:       "localhost",
		NextProtos:       []string{defaultALPN},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	assertTLSHandshakeRejection(t, "serverAuth-only client cert", addr, wrongCfg)

	//  3. Valid 3-tier client fullchain.pem (leaf + intermediate) + 3-tier server fullchain.pem MUST succeed
	goodCert, err := tls.LoadX509KeyPair(
		os.Getenv("SPARK_CLI_FULLCHAIN_CERT"),
		os.Getenv("SPARK_CLI_KEY"),
	)
	if err != nil {
		t.Fatalf("load valid client fullchain: %v", err)
	}
	if len(goodCert.Certificate) < 2 {
		t.Fatalf("expected >=2 certs in client fullchain, got %d", len(goodCert.Certificate))
	}

	const numClients = 12
	var wg sync.WaitGroup
	errCh := make(chan error, numClients)
	for i := 0; i < numClients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := &tls.Config{
				RootCAs:          roots,
				Certificates:     []tls.Certificate{goodCert},
				ServerName:       "localhost",
				NextProtos:       []string{"h3"},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
			}
			c, err := quic.DialAddr(ctx, addr, cfg, makeQUICConfig())
			if err != nil {
				errCh <- fmt.Errorf("client %d dial: %w", id, err)
				return
			}
			defer c.CloseWithError(0, "done")
			cs := c.ConnectionState().TLS
			if len(cs.PeerCertificates) < 2 {
				errCh <- fmt.Errorf("client %d expected server fullchain (>=2 certs), got %d", id, len(cs.PeerCertificates))
				return
			}
			body, err := doRawH3Get(ctx, c, fmt.Sprintf("/mtls-ok-%d", id))
			if err != nil {
				errCh <- fmt.Errorf("client %d H3 GET: %w", id, err)
				return
			}
			want := fmt.Sprintf("ECHO: /mtls-ok-%d", id)
			if !bytes.Contains(body, []byte(want)) {
				errCh <- fmt.Errorf("client %d unexpected body %q", id, body)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	//  4. Scrape GET /metrics across 4 fresh connections -> every worker MUST report server-wide totals (>=13 handshakes)
	for s := 0; s < 4; s++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cfg := &tls.Config{
			RootCAs:          roots,
			Certificates:     []tls.Certificate{goodCert},
			ServerName:       "localhost",
			NextProtos:       []string{"h3"},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519},
		}
		c, err := quic.DialAddr(ctx, addr, cfg, makeQUICConfig())
		if err != nil {
			cancel()
			t.Fatalf("metrics scrape %d dial failed: %v", s, err)
		}
		promBytes, err := doRawH3Get(ctx, c, "/metrics")
		_ = c.CloseWithError(0, "done")
		cancel()
		if err != nil {
			t.Fatalf("metrics scrape %d GET /metrics failed: %v", s, err)
		}
		var hsTotal uint64
		var foundHS bool
		for _, line := range strings.Split(string(promBytes), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "quic_handshakes_ok_total ") {
				valStr := strings.TrimSpace(strings.TrimPrefix(line, "quic_handshakes_ok_total "))
				v, pErr := strconv.ParseUint(valStr, 10, 64)
				if pErr != nil {
					t.Fatalf("parse quic_handshakes_ok_total %q: %v", line, pErr)
				}
				hsTotal = v
				foundHS = true
			}
		}
		if !foundHS || hsTotal < uint64(numClients+1) {
			t.Fatalf("scrape %d returned non-aggregated shard metrics: hsTotal=%d (want >=%d)\n%s",
				s, hsTotal, numClients+1, string(promBytes))
		}
	}
}

func TestGracefulShutdownDrainsActiveTransfers(t *testing.T) {
	if os.Getenv("SPARK_DRAIN_TEST") != "1" {
		t.Skip("skipping graceful drain test (SPARK_DRAIN_TEST != 1)")
	}
	pidStr := os.Getenv("SPARK_SERVER_PID")
	srvPID, err := strconv.Atoi(pidStr)
	if err != nil || srvPID <= 1 {
		t.Fatalf("invalid SPARK_SERVER_PID=%q: %v", pidStr, err)
	}
	wantAsset, err := os.ReadFile(os.Getenv("SPARK_DRAIN_ASSET"))
	if err != nil || len(wantAsset) < 65536 {
		t.Fatalf("read SPARK_DRAIN_ASSET: len=%d err=%v", len(wantAsset), err)
	}

	addr := serverAddrV4()
	const numWorkersClients = 8
	var startedWG sync.WaitGroup
	var doneWG sync.WaitGroup
	errCh := make(chan error, numWorkersClients)

	for i := 0; i < numWorkersClients; i++ {
		startedWG.Add(1)
		doneWG.Add(1)
		go func(id int) {
			defer doneWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			c, err := quic.DialAddr(ctx, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
			if err != nil {
				startedWG.Done()
				errCh <- fmt.Errorf("drain client %d dial: %w", id, err)
				return
			}
			defer c.CloseWithError(0, "done")

			ctrl, err := c.OpenUniStreamSync(ctx)
			if err != nil {
				startedWG.Done()
				errCh <- fmt.Errorf("drain client %d ctrl: %w", id, err)
				return
			}
			_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})

			if id < 4 {
				//  Multi-chunk static file download (/asset.bin = 128 KB) paced across ~280 ms (> 100 ms old cap!)
				qpack := []byte{
					0x00, 0x00, 0xD1, 0xD7,
					0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
					0x51, 0x0A, '/', 'a', 's', 's', 'e', 't', '.', 'b', 'i', 'n',
				}
				var req []byte
				req = appendQUICVarInt(req, 0x01)
				req = appendQUICVarInt(req, uint64(len(qpack)))
				req = append(req, qpack...)

				s, err := c.OpenStreamSync(ctx)
				if err != nil {
					startedWG.Done()
					errCh <- fmt.Errorf("download client %d open stream: %w", id, err)
					return
				}
				if _, err := s.Write(req); err != nil {
					startedWG.Done()
					errCh <- fmt.Errorf("download client %d write req: %w", id, err)
					return
				}
				_ = s.Close()

				var raw []byte
				buf := make([]byte, 8192)
				signaled := false
				for {
					n, rErr := s.Read(buf)
					if n > 0 {
						raw = append(raw, buf[:n]...)
						if !signaled {
							signaled = true
							startedWG.Done()
						}
						time.Sleep(15 * time.Millisecond)
					}
					if rErr == io.EOF {
						break
					}
					if rErr != nil {
						if !signaled {
							startedWG.Done()
						}
						errCh <- fmt.Errorf("download client %d read after %d bytes: %w", id, len(raw), rErr)
						return
					}
				}
				if !signaled {
					startedWG.Done()
				}
				body, dErr := decodeH3DataFrames(raw)
				if dErr != nil {
					errCh <- fmt.Errorf("download client %d decode H3: %w", id, dErr)
					return
				}
				if !bytes.Equal(body, wantAsset) {
					errCh <- fmt.Errorf("download client %d size/data mismatch: got %d want %d", id, len(body), len(wantAsset))
				}
			} else {
				//  Multi-packet bidirectional H3 POST streamed across ~300 ms (> 100 ms old cap!)
				qpack := []byte{
					0x00, 0x00, 0xD4, 0xD7,
					0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
					0x51, 0x0D, '/', 'd', 'r', 'a', 'i', 'n', '-', 's', 't', 'r', 'e', 'a', 'm',
				}
				var hdr []byte
				hdr = appendQUICVarInt(hdr, 0x01)
				hdr = appendQUICVarInt(hdr, uint64(len(qpack)))
				hdr = append(hdr, qpack...)

				s, err := c.OpenStreamSync(ctx)
				if err != nil {
					startedWG.Done()
					errCh <- fmt.Errorf("post client %d open stream: %w", id, err)
					return
				}
				if _, err := s.Write(hdr); err != nil {
					startedWG.Done()
					errCh <- fmt.Errorf("post client %d write hdr: %w", id, err)
					return
				}

				chunkPayload := bytes.Repeat([]byte{byte('A' + id)}, 400)
				var expected []byte
				for step := 0; step < 10; step++ {
					var df []byte
					df = appendQUICVarInt(df, 0x00)
					df = appendQUICVarInt(df, uint64(len(chunkPayload)))
					df = append(df, chunkPayload...)
					if _, err := s.Write(df); err != nil {
						if step == 0 {
							startedWG.Done()
						}
						errCh <- fmt.Errorf("post client %d write step %d: %w", id, step, err)
						return
					}
					expected = append(expected, chunkPayload...)
					if step == 0 {
						startedWG.Done()
					}
					time.Sleep(30 * time.Millisecond)
				}
				if err := s.Close(); err != nil {
					errCh <- fmt.Errorf("post client %d close: %w", id, err)
					return
				}
				raw, err := io.ReadAll(s)
				if err != nil {
					errCh <- fmt.Errorf("post client %d read response: %w", id, err)
					return
				}
				gotBody, err := decodeH3DataFrames(raw)
				if err != nil {
					errCh <- fmt.Errorf("post client %d decode response: %w", id, err)
					return
				}
				if !bytes.Equal(gotBody, expected) {
					errCh <- fmt.Errorf("post client %d body mismatch: got %d B want %d B", id, len(gotBody), len(expected))
				}
			}
		}(i)
	}

	//  Wait until all 8 streams across the 4 workers are actively mid-transfer, then send SIGTERM!
	startedWG.Wait()
	time.Sleep(40 * time.Millisecond)
	if err := syscall.Kill(srvPID, syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM server pid %d failed: %v", srvPID, err)
	}

	doneWG.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
}

func captureOneClientInitial(t *testing.T, cliBin string) (dcid, scid, payload []byte) {
	t.Helper()
	uconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer uconn.Close()

	port := strconv.Itoa(uconn.LocalAddr().(*net.UDPAddr).Port)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, cliBin, "--port", port, "--dev-cert")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", cliBin, err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	_ = uconn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	buf := make([]byte, 2048)
	n, _, err := uconn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP Initial from %s: %v", cliBin, err)
	}
	pkt := buf[:n]
	if n < 1200 || (pkt[0]&0xC0) != 0xC0 {
		t.Fatalf("unexpected Initial datagram len=%d hdr=0x%02x", n, pkt[0])
	}
	dcidLen := int(pkt[5])
	if dcidLen != 8 || 6+dcidLen >= n {
		t.Fatalf("unexpected DCID len=%d", dcidLen)
	}
	dcid = append([]byte(nil), pkt[6:6+dcidLen]...)
	scidPos := 6 + dcidLen
	scidLen := int(pkt[scidPos])
	if scidLen != 8 || scidPos+1+scidLen >= n {
		t.Fatalf("unexpected SCID len=%d", scidLen)
	}
	scid = append([]byte(nil), pkt[scidPos+1:scidPos+1+scidLen]...)
	payload = append([]byte(nil), pkt[scidPos+1+scidLen:]...)
	return dcid, scid, payload
}

func TestClientEphemeralRandomness(t *testing.T) {
	cliBin := os.Getenv("SPARK_CLIENT_BIN")
	if cliBin == "" {
		t.Skip("skipping client randomness check (SPARK_CLIENT_BIN unset)")
	}
	dcid1, scid1, pay1 := captureOneClientInitial(t, cliBin)
	dcid2, scid2, pay2 := captureOneClientInitial(t, cliBin)

	if bytes.Equal(dcid1, dcid2) {
		t.Fatalf("client reused fixed Initial DCID across connections: %x", dcid1)
	}
	if bytes.Equal(scid1, scid2) {
		t.Fatalf("client reused fixed Client SCID across connections: %x", scid1)
	}
	if bytes.Equal(pay1, pay2) {
		t.Fatalf("client emitted identical Initial payload (fixed secret/random) across connections")
	}
}

func TestHTTP3MalformedHeadersAndFIFONonBlocking(t *testing.T) {
	if os.Getenv("SPARK_H3_STRICT_TEST") != "1" {
		t.Skip("skipping strict HTTP/3 malformed-header & FIFO test (SPARK_H3_STRICT_TEST != 1)")
	}
	addr := serverAddrV4()

	cases := []struct {
		name  string
		qpack []byte
	}{
		{
			name: "missing :method",
			qpack: []byte{
				0x00, 0x00,
				0xD7, // :scheme https
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x51, 0x01, '/',
			},
		},
		{
			name: "missing :scheme",
			qpack: []byte{
				0x00, 0x00,
				0xD1, // :method GET
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x51, 0x01, '/',
			},
		},
		{
			name: "missing :path",
			qpack: []byte{
				0x00, 0x00,
				0xD1, // :method GET
				0xD7, // :scheme https
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
			},
		},
		{
			name: "duplicate :method",
			qpack: []byte{
				0x00, 0x00,
				0xD1, // :method GET
				0xD4, // :method POST
				0xD7, // :scheme https
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x51, 0x01, '/',
			},
		},
		{
			name: "uppercase header name",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0xC1,
				0x26, 'X', '-', 'T', 'e', 's', 't', 0x01, '1',
			},
		},
		{
			name: "forbidden connection header",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0xC1,
				0x27, 0x03, 'c', 'o', 'n', 'n', 'e', 'c', 't', 'i', 'o', 'n',
				0x0A, 'k', 'e', 'e', 'p', '-', 'a', 'l', 'i', 'v', 'e',
			},
		},
		{
			name: "missing both :authority and host",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0xC1,
			},
		},
		{
			name: "empty :authority via static index 0 (0xC0)",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0xC0, 0xC1,
			},
		},
		{
			name: "empty :authority literal (0x50 0x00)",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0x50, 0x00, 0xC1,
			},
		},
		{
			name: "empty host header without :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0xC1,
				0x24, 'h', 'o', 's', 't', 0x00,
			},
		},
		{
			name: "conflicting :authority and host",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0xC1,
				0x24, 'h', 'o', 's', 't',
				0x0D, 'o', 't', 'h', 'e', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e',
			},
		},
		{
			name: "duplicate host headers",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0xC1,
				0x24, 'h', 'o', 's', 't', 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x24, 'h', 'o', 's', 't', 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
			},
		},
		{
			name: "prohibited userinfo u@localhost in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x0B, 'u', '@', 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0xC1,
			},
		},
		{
			name: "prohibited userinfo u@localhost in host",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0xC1,
				0x24, 'h', 'o', 's', 't',
				0x0B, 'u', '@', 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
			},
		},
		{
			name: "malformed IPv6 [:] in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x03, '[', ':', ']',
				0xC1,
			},
		},
		{
			name: "malformed IPv6 [::::] in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x06, '[', ':', ':', ':', ':', ']',
				0xC1,
			},
		},
		{
			name: "malformed IPv6 [1:2:3] in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x07, '[', '1', ':', '2', ':', '3', ']',
				0xC1,
			},
		},
		{
			name: "malformed IPv6 [12345::1] (>4 hex digits) in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x0A, '[', '1', '2', '3', '4', '5', ':', ':', '1', ']',
				0xC1,
			},
		},
		{
			name: "malformed IPv6 [1::2::3] (double compression) in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x09, '[', '1', ':', ':', '2', ':', ':', '3', ']',
				0xC1,
			},
		},
		{
			name: "malformed IPv6 [1:2:3:4:5:6:7::8] (8 groups + ::) in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x12, '[', '1', ':', '2', ':', '3', ':', '4', ':', '5', ':', '6', ':', '7', ':', ':', '8', ']',
				0xC1,
			},
		},
		{
			name: "malformed embedded IPv4 [::ffff:256.0.0.1] in :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x12, '[', ':', ':', 'f', 'f', 'f', 'f', ':', '2', '5', '6', '.', '0', '.', '0', '.', '1', ']',
				0xC1,
			},
		},
		{
			name: "malformed IPv6 [1:2:3] in Host header",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7, 0xC1,
				0x24, 'h', 'o', 's', 't',
				0x07, '[', '1', ':', '2', ':', '3', ']',
			},
		},
		{
			name: "non-numeric content-length abc",
			qpack: []byte{
				0x00, 0x00,
				0xD4, 0xD7,
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x51, 0x05, '/', 'e', 'c', 'h', 'o',
				0x54, 0x03, 'a', 'b', 'c',
			},
		},
		{
			name: "conflicting duplicate content-length 5 and 9",
			qpack: []byte{
				0x00, 0x00,
				0xD4, 0xD7,
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x51, 0x05, '/', 'e', 'c', 'h', 'o',
				0x54, 0x01, '5',
				0x54, 0x01, '9',
			},
		},
		{
			name: "GET /healthz declaring content-length 9 with 0-byte body",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
				0x51, 0x08, '/', 'h', 'e', 'a', 'l', 't', 'h', 'z',
				0x54, 0x01, '9',
			},
		},
	}

	for _, tc := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := quic.DialAddr(ctx, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
		if err != nil {
			cancel()
			t.Fatalf("%s: dial failed: %v", tc.name, err)
		}
		ctrl, err := c.OpenUniStreamSync(ctx)
		if err != nil {
			_ = c.CloseWithError(0, "err")
			cancel()
			t.Fatalf("%s: open ctrl failed: %v", tc.name, err)
		}
		_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})

		var req []byte
		req = appendQUICVarInt(req, 0x01)
		req = appendQUICVarInt(req, uint64(len(tc.qpack)))
		req = append(req, tc.qpack...)

		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			_ = c.CloseWithError(0, "err")
			cancel()
			t.Fatalf("%s: open stream failed: %v", tc.name, err)
		}
		_, _ = s.Write(req)
		_ = s.Close()

		raw, rErr := io.ReadAll(s)
		_ = c.CloseWithError(0, "done")
		cancel()

		if rErr == nil {
			t.Fatalf("%s: expected H3_MESSAGE_ERROR (0x10e) rejection, but received %d response bytes!", tc.name, len(raw))
		}
		var appErr *quic.ApplicationError
		if !errors.As(rErr, &appErr) || uint64(appErr.ErrorCode) != 0x10e {
			t.Fatalf("%s: expected ApplicationError 0x10e (H3_MESSAGE_ERROR), got: %T (%v)", tc.name, rErr, rErr)
		}
	}

	//  Content-Length vs DATA byte-count mismatch probes (single-packet & multi-packet split)
	clBodyMismatchCases := []struct {
		name      string
		clVal     string
		body      []byte
		splitSend bool
	}{
		{
			name:      "1-byte body declaring content-length 9 (single packet)",
			clVal:     "9",
			body:      []byte("X"),
			splitSend: false,
		},
		{
			name:      "1-byte body declaring content-length 9 (split packets)",
			clVal:     "9",
			body:      []byte("X"),
			splitSend: true,
		},
		{
			name:      "9-byte body declaring content-length 1",
			clVal:     "1",
			body:      []byte("123456789"),
			splitSend: false,
		},
	}
	for _, mc := range clBodyMismatchCases {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := quic.DialAddr(ctx, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
		if err != nil {
			cancel()
			t.Fatalf("%s: dial failed: %v", mc.name, err)
		}
		ctrl, err := c.OpenUniStreamSync(ctx)
		if err != nil {
			_ = c.CloseWithError(0, "err")
			cancel()
			t.Fatalf("%s: open ctrl failed: %v", mc.name, err)
		}
		_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})

		qpack := []byte{
			0x00, 0x00,
			0xD4, 0xD7,
			0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
			0x51, 0x05, '/', 'e', 'c', 'h', 'o',
			0x54, byte(len(mc.clVal)),
		}
		qpack = append(qpack, []byte(mc.clVal)...)

		var hdrFrame []byte
		hdrFrame = appendQUICVarInt(hdrFrame, 0x01)
		hdrFrame = appendQUICVarInt(hdrFrame, uint64(len(qpack)))
		hdrFrame = append(hdrFrame, qpack...)

		var dataFrame []byte
		dataFrame = appendQUICVarInt(dataFrame, 0x00)
		dataFrame = appendQUICVarInt(dataFrame, uint64(len(mc.body)))
		dataFrame = append(dataFrame, mc.body...)

		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			_ = c.CloseWithError(0, "err")
			cancel()
			t.Fatalf("%s: open stream failed: %v", mc.name, err)
		}
		if mc.splitSend {
			_, _ = s.Write(hdrFrame)
			time.Sleep(15 * time.Millisecond)
			_, _ = s.Write(dataFrame)
			_ = s.Close()
		} else {
			_, _ = s.Write(append(hdrFrame, dataFrame...))
			_ = s.Close()
		}
		raw, rErr := io.ReadAll(s)
		_ = c.CloseWithError(0, "done")
		cancel()

		if rErr == nil || len(raw) > 0 {
			t.Fatalf("%s: expected H3_MESSAGE_ERROR (0x10e) with 0 response bytes, got err=%v len=%d (%x)", mc.name, rErr, len(raw), raw)
		}
		var appErr *quic.ApplicationError
		if !errors.As(rErr, &appErr) || uint64(appErr.ErrorCode) != 0x10e {
			t.Fatalf("%s: expected ApplicationError 0x10e (H3_MESSAGE_ERROR), got: %T (%v)", mc.name, rErr, rErr)
		}
	}

	//  Positive check: POST /echo with exact matching content-length: 9 and 9-byte body MUST succeed!
	{
		ctxOK, cancelOK := context.WithTimeout(context.Background(), 3*time.Second)
		cOK, err := quic.DialAddr(ctxOK, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
		if err != nil {
			cancelOK()
			t.Fatalf("valid content-length 9 dial: %v", err)
		}
		ctrl, err := cOK.OpenUniStreamSync(ctxOK)
		if err != nil {
			_ = cOK.CloseWithError(0, "err")
			cancelOK()
			t.Fatalf("valid content-length 9 ctrl: %v", err)
		}
		_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})
		qpack := []byte{
			0x00, 0x00,
			0xD4, 0xD7,
			0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
			0x51, 0x05, '/', 'e', 'c', 'h', 'o',
			0x54, 0x01, '9',
		}
		body9 := []byte("123456789")
		var reqOK []byte
		reqOK = appendQUICVarInt(reqOK, 0x01)
		reqOK = appendQUICVarInt(reqOK, uint64(len(qpack)))
		reqOK = append(reqOK, qpack...)
		reqOK = appendQUICVarInt(reqOK, 0x00)
		reqOK = appendQUICVarInt(reqOK, uint64(len(body9)))
		reqOK = append(reqOK, body9...)

		sOK, err := cOK.OpenStreamSync(ctxOK)
		if err != nil {
			_ = cOK.CloseWithError(0, "err")
			cancelOK()
			t.Fatalf("valid content-length 9 stream: %v", err)
		}
		_, _ = sOK.Write(reqOK)
		_ = sOK.Close()
		rawOK, err := io.ReadAll(sOK)
		_ = cOK.CloseWithError(0, "done")
		cancelOK()
		if err != nil {
			t.Fatalf("valid content-length 9 read failed: %v", err)
		}
		got9, err := decodeH3DataFrames(rawOK)
		if err != nil || !bytes.Equal(got9, body9) {
			t.Fatalf("valid content-length 9 body mismatch: err=%v got=%q want=%q", err, got9, body9)
		}
	}

	//  Positive authority/Host checks: (a) Host-only without :authority, (b) case-insensitive matching :authority + Host
	validAuthCases := []struct {
		name  string
		qpack []byte
	}{
		{
			name: "valid Host-only without :authority",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x51, 0x0A, '/', 'h', 'e', 'l', 'l', 'o', '.', 't', 'x', 't',
				0x24, 'h', 'o', 's', 't', 0x0E, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', ':', '4', '4', '3', '3',
			},
		},
		{
			name: "valid case-insensitive matching :authority and host",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x0E, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', ':', '4', '4', '3', '3',
				0x51, 0x0A, '/', 'h', 'e', 'l', 'l', 'o', '.', 't', 'x', 't',
				0x24, 'h', 'o', 's', 't', 0x0E, 'L', 'o', 'c', 'a', 'l', 'H', 'o', 's', 't', ':', '4', '4', '3', '3',
			},
		},
		{
			name: "valid IPv6 [::1]:4433",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x0A, '[', ':', ':', '1', ']', ':', '4', '4', '3', '3',
				0x51, 0x0A, '/', 'h', 'e', 'l', 'l', 'o', '.', 't', 'x', 't',
			},
		},
		{
			name: "valid embedded IPv4 [::ffff:127.0.0.1]:4433",
			qpack: []byte{
				0x00, 0x00,
				0xD1, 0xD7,
				0x50, 0x17, '[', ':', ':', 'f', 'f', 'f', 'f', ':', '1', '2', '7', '.', '0', '.', '0', '.', '1', ']', ':', '4', '4', '3', '3',
				0x51, 0x0A, '/', 'h', 'e', 'l', 'l', 'o', '.', 't', 'x', 't',
			},
		},
	}
	for _, vc := range validAuthCases {
		ctxV, cancelV := context.WithTimeout(context.Background(), 3*time.Second)
		cV, err := quic.DialAddr(ctxV, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
		if err != nil {
			cancelV()
			t.Fatalf("%s dial: %v", vc.name, err)
		}
		ctrl, err := cV.OpenUniStreamSync(ctxV)
		if err != nil {
			_ = cV.CloseWithError(0, "err")
			cancelV()
			t.Fatalf("%s ctrl: %v", vc.name, err)
		}
		_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})
		var reqV []byte
		reqV = appendQUICVarInt(reqV, 0x01)
		reqV = appendQUICVarInt(reqV, uint64(len(vc.qpack)))
		reqV = append(reqV, vc.qpack...)
		sV, err := cV.OpenStreamSync(ctxV)
		if err != nil {
			_ = cV.CloseWithError(0, "err")
			cancelV()
			t.Fatalf("%s stream: %v", vc.name, err)
		}
		_, _ = sV.Write(reqV)
		_ = sV.Close()
		rawV, err := io.ReadAll(sV)
		_ = cV.CloseWithError(0, "done")
		cancelV()
		if err != nil {
			t.Fatalf("%s read failed: %v", vc.name, err)
		}
		gotV, err := decodeH3DataFrames(rawV)
		if err != nil || !bytes.Equal(gotV, []byte("HELLO_STATIC")) {
			t.Fatalf("%s unexpected body: err=%v got=%q", vc.name, err, gotV)
		}
	}

	//  Verify FIFO inside --www is rejected non-blockingly (<500ms) and worker still serves regular files immediately!
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
	if err != nil {
		t.Fatalf("FIFO check dial: %v", err)
	}
	defer c.CloseWithError(0, "done")

	t0 := time.Now()
	fifoBody, err := doRawH3Get(ctx, c, "/hang.fifo")
	if err != nil {
		t.Fatalf("FIFO GET /hang.fifo failed or timed out: %v", err)
	}
	if !strings.Contains(string(fifoBody), "404") {
		t.Fatalf("expected 404 response body for /hang.fifo, got %q", string(fifoBody))
	}
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("FIFO GET /hang.fifo took too long (%v)", elapsed)
	}

	c2, err := quic.DialAddr(ctx, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
	if err != nil {
		t.Fatalf("GET /hello.txt dial after FIFO probe failed: %v", err)
	}
	defer c2.CloseWithError(0, "done")
	okBody, err := doRawH3Get(ctx, c2, "/hello.txt")
	if err != nil {
		t.Fatalf("GET /hello.txt after FIFO probe failed: %v", err)
	}
	if string(okBody) != "HELLO_STATIC" {
		t.Fatalf("GET /hello.txt mismatch: got %q want %q", string(okBody), "HELLO_STATIC")
	}
}

type dcidSnifferConn struct {
	inner *net.UDPConn
	mu    sync.Mutex
	dcid  []byte
	peer  net.Addr
}

func (s *dcidSnifferConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return s.inner.ReadFrom(p)
}

func (s *dcidSnifferConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) >= 20 && (p[0]&0x80) == 0 {
		s.mu.Lock()
		if len(s.dcid) == 0 {
			s.dcid = append([]byte(nil), p[1:9]...)
			s.peer = addr
		}
		s.mu.Unlock()
	}
	return s.inner.WriteTo(p, addr)
}

func (s *dcidSnifferConn) Close() error                       { return s.inner.Close() }
func (s *dcidSnifferConn) LocalAddr() net.Addr                { return s.inner.LocalAddr() }
func (s *dcidSnifferConn) SetDeadline(t time.Time) error      { return s.inner.SetDeadline(t) }
func (s *dcidSnifferConn) SetReadDeadline(t time.Time) error  { return s.inner.SetReadDeadline(t) }
func (s *dcidSnifferConn) SetWriteDeadline(t time.Time) error { return s.inner.SetWriteDeadline(t) }

func TestInvalidPacketsDoNotExtendIdleTimeout(t *testing.T) {
	if os.Getenv("SPARK_IDLE_AUTH_TEST") != "1" {
		t.Skip("skipping authenticated idle-timeout test (SPARK_IDLE_AUTH_TEST != 1)")
	}
	addr := serverAddrV4()
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	uconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	sniffer := &dcidSnifferConn{inner: uconn}
	tr := &quic.Transport{Conn: sniffer}
	defer tr.Close()

	qcfg := &quic.Config{
		MaxIdleTimeout:       5 * time.Second,
		HandshakeIdleTimeout: 3 * time.Second,
		KeepAlivePeriod:      0,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	conn, err := tr.Dial(ctx, raddr, makeTLSConfig(t, defaultALPN), qcfg)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	if _, err := roundTripStreamErr(conn, []byte("warmup-auth")); err != nil {
		t.Fatalf("warmup stream failed: %v", err)
	}

	sniffer.mu.Lock()
	dcid := append([]byte(nil), sniffer.dcid...)
	peer := sniffer.peer
	sniffer.mu.Unlock()
	if len(dcid) != 8 || peer == nil {
		t.Fatalf("failed to capture 8-byte server DCID (len=%d)", len(dcid))
	}

	// RFC 9000 section 10.1 floors the advertised 300 ms at three PTOs.
	// Allow for the initial RTT (333 ms), variation (166 ms) and ACK delay.
	// run_interop.sh provides a single server slot. Its reuse is observable
	// even if the first client already honored the negotiated idle timeout.
	type dialResult struct {
		conn quic.Connection
		err  error
	}
	ready := make(chan dialResult, 1)
	probeTLS := makeTLSConfig(t, defaultALPN)
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(3500 * time.Millisecond):
		}
		c, err := quic.DialAddr(ctx, addr, probeTLS, qcfg)
		ready <- dialResult{c, err}
	}()
	var ctrlConn quic.Connection
	for step := 0; ctrlConn == nil; step++ {
		badShort := make([]byte, 48)
		badShort[0] = 0x43
		copy(badShort[1:9], dcid)
		for k := 9; k < len(badShort); k++ {
			badShort[k] = byte((step*37 + k*13) ^ 0xA5)
		}
		if _, err := sniffer.inner.WriteTo(badShort, peer); err != nil {
			t.Fatal(err)
		}

		badInit := make([]byte, 1200)
		badInit[0] = 0xC3
		badInit[4] = 0x01 // QUIC v1
		badInit[5] = 0x08
		copy(badInit[6:14], dcid)
		badInit[14] = 0x08
		for k := 15; k < len(badInit); k++ {
			badInit[k] = byte((step*53 + k*7) ^ 0x5C)
		}
		if _, err := sniffer.inner.WriteTo(badInit, peer); err != nil {
			t.Fatal(err)
		}
		// Keep sending through the probe handshake so a late retransmission
		// cannot succeed merely because the invalid traffic stopped.
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case r := <-ready:
			if r.err != nil {
				t.Fatalf("server did not release its only slot: %v", r.err)
			}
			ctrlConn = r.conn
		case <-time.After(70 * time.Millisecond):
		}
	}

	// Positive control on the newly admitted connection.
	defer ctrlConn.CloseWithError(0, "done")
	for i := 0; i < 5; i++ {
		time.Sleep(120 * time.Millisecond)
		if _, err := roundTripStreamErr(ctrlConn, []byte("valid-keepalive")); err != nil {
			t.Fatalf("authenticated traffic failed to extend idle lifetime at step %d: %v", i, err)
		}
	}
}

func TestSustainedCapacityExhaustionAndRecovery(t *testing.T) {
	if os.Getenv("SPARK_EXHAUSTION_TEST") != "1" {
		t.Skip("skipping sustained capacity exhaustion test (SPARK_EXHAUSTION_TEST != 1)")
	}
	addr := serverAddrV4()
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}

	//  1. Blast 40 spoofed/garbage 1200B Initial datagrams concurrently with 56 real QUIC clients
	//     against a constrained server (max_connections=24, retry_hs_threshold=6, idle_timeout_ms=400).
	go func() {
		uc, uErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if uErr != nil {
			return
		}
		defer uc.Close()
		pkt := make([]byte, 1200)
		pkt[0] = 0xC3
		pkt[4] = 0x01
		pkt[5] = 0x08
		pkt[14] = 0x08
		for i := 0; i < 40; i++ {
			for k := 6; k < 24; k++ {
				pkt[k] = byte(i*19 + k*11 + 1)
			}
			_, _ = uc.WriteToUDP(pkt, raddr)
		}
	}()

	var wg sync.WaitGroup
	var wave1OK atomic.Int32
	for i := 0; i < 56; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			defer cancel()
			c, dErr := quic.DialAddr(ctx, addr, makeTLSConfig(t, defaultALPN), makeQUICConfig())
			if dErr != nil {
				return
			}
			defer c.CloseWithError(0, "wave1")
			for sIdx := 0; sIdx < 3; sIdx++ {
				if _, rErr := roundTripStreamErr(c, []byte(fmt.Sprintf("w1-%d-%d", id, sIdx))); rErr == nil {
					wave1OK.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	if wave1OK.Load() == 0 {
		t.Fatalf("zero streams succeeded during Wave 1 capacity pressure")
	}

	//  Wait for 400ms idle_timeout_ms + 100ms drain_period_ms reclamation, then verify 100% recovery!
	time.Sleep(750 * time.Millisecond)

	for i := 0; i < 12; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, dErr := quic.DialAddr(ctx, addr, makeTLSConfig(t, "h3"), makeQUICConfig())
		if dErr != nil {
			cancel()
			t.Fatalf("post-exhaustion recovery client %d dial failed: %v", i, dErr)
		}
		body, gErr := doRawH3Get(ctx, c, "/metrics")
		_ = c.CloseWithError(0, "recovered")
		cancel()
		if gErr != nil {
			t.Fatalf("post-exhaustion recovery client %d /metrics failed: %v", i, gErr)
		}
		if !strings.Contains(string(body), "quic_retries_sent_total ") {
			t.Fatalf("recovery /metrics missing quic_retries_sent_total")
		}
	}
}

func appendQPACKPlainCookie(dst []byte, val string) []byte {
	dst = append(dst, 0x55) // Static table index 5 ("cookie")
	n := len(val)
	if n < 127 {
		dst = append(dst, byte(n))
	} else {
		dst = append(dst, 0x7F)
		rem := n - 127
		for rem >= 128 {
			dst = append(dst, byte(0x80|(rem&0x7F)))
			rem >>= 7
		}
		dst = append(dst, byte(rem))
	}
	return append(dst, val...)
}

func TestHTTP3LargeCookiesAndFieldSectionLimits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := quic.DialAddr(ctx, serverAddrV4(), makeTLSConfig(t, "h3"), makeQUICConfig())
	if err != nil {
		t.Fatalf("H3 large-cookie dial failed: %v", err)
	}
	defer c.CloseWithError(0, "done")

	ctrl, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatalf("open H3 control stream failed: %v", err)
	}
	_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})

	sendCookiesReq := func(path string, cookieSizes []int, chunkSize int) ([]byte, error) {
		qpack := []byte{
			0x00, 0x00, 0xD1, 0xD7,
			0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
			0x51, byte(len(path)),
		}
		qpack = append(qpack, path...)
		for i, sz := range cookieSizes {
			v := fmt.Sprintf("sid%d=", i) + strings.Repeat("k", sz-5)
			qpack = appendQPACKPlainCookie(qpack, v)
		}
		var frame []byte
		frame = appendQUICVarInt(frame, 0x01)
		frame = appendQUICVarInt(frame, uint64(len(qpack)))
		frame = append(frame, qpack...)

		s, sErr := c.OpenStreamSync(ctx)
		if sErr != nil {
			return nil, sErr
		}
		if chunkSize <= 0 {
			if _, wErr := s.Write(frame); wErr != nil {
				return nil, wErr
			}
		} else {
			for off := 0; off < len(frame); off += chunkSize {
				end := off + chunkSize
				if end > len(frame) {
					end = len(frame)
				}
				if _, wErr := s.Write(frame[off:end]); wErr != nil {
					return nil, wErr
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
		_ = s.Close()
		return io.ReadAll(s)
	}

	// 1. Single 600B and 1,000B session cookies succeed (200 OK)
	for _, sz := range []int{513, 750, 1000} {
		raw, rErr := sendCookiesReq("/cookie-ok", []int{sz}, 0)
		if rErr != nil || !bytes.Contains(raw, []byte("ECHO: /cookie-ok")) {
			t.Fatalf("%d-byte cookie failed: err=%v raw=%q", sz, rErr, raw)
		}
	}

	// 2. Four 450-byte cookies (~1,980B uncompressed, multi-packet) succeed both intact and 400B-chunked
	for _, chunk := range []int{0, 400} {
		raw, rErr := sendCookiesReq("/four-cookies", []int{450, 450, 450, 450}, chunk)
		if rErr != nil || !bytes.Contains(raw, []byte("ECHO: /four-cookies")) {
			t.Fatalf("four 450B cookies (chunk=%d) failed: err=%v raw=%q", chunk, rErr, raw)
		}
	}

	// 3. Twelve 1,000-byte cookies (~12.6 KiB <= 16 KiB SETTINGS_MAX_FIELD_SECTION_SIZE) across 10+ packets succeed
	twelve := make([]int, 12)
	for i := range twelve {
		twelve[i] = 1000
	}
	raw12, err12 := sendCookiesReq("/twelve-1k", twelve, 900)
	if err12 != nil || !bytes.Contains(raw12, []byte("ECHO: /twelve-1k")) {
		t.Fatalf("twelve 1000B cookies (~12.6 KiB) failed: err=%v raw=%q", err12, raw12)
	}

	// 4. Oversized >16 KiB valid QPACK field section returns HTTP 431 without killing the HTTP/3 connection!
	seventeen := make([]int, 17)
	for i := range seventeen {
		seventeen[i] = 1000
	}
	raw431, err431 := sendCookiesReq("/too-big", seventeen, 1100)
	if err431 != nil || !bytes.Contains(raw431, []byte("431")) {
		t.Fatalf("oversized >16 KiB cookie request expected 431 response without connection close, got err=%v raw=%q", err431, raw431)
	}

	// 5. Subsequent request on the SAME HTTP/3 connection still succeeds (connection was NOT closed!)
	rawAfter, errAfter := sendCookiesReq("/still-alive", []int{600}, 0)
	if errAfter != nil || !bytes.Contains(rawAfter, []byte("ECHO: /still-alive")) {
		t.Fatalf("follow-up request on same H3 connection after 431 failed: err=%v raw=%q", errAfter, rawAfter)
	}
}

// appendQPACKStr appends a QPACK string literal (H=0) with an N-bit prefix length (RFC 7541 §5.1).
func appendQPACKStr(dst []byte, tag byte, nBits uint, val string) []byte {
	maxP := (1 << nBits) - 1
	n := len(val)
	if n < maxP {
		dst = append(dst, tag|byte(n))
	} else {
		dst = append(dst, tag|byte(maxP))
		rem := n - maxP
		for rem >= 128 {
			dst = append(dst, byte(0x80|(rem&0x7F)))
			rem >>= 7
		}
		dst = append(dst, byte(rem))
	}
	return append(dst, val...)
}

// RFC 9110 §4.1 / §15.5.15: request-targets beyond 256 bytes must be routed byte-exactly
// (never shortened); over-long well-formed targets get an explicit 414 and the HTTP/3
// connection stays usable.
func TestHTTP3LongPathsPreservedAndOversizedRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	c, err := quic.DialAddr(ctx, serverAddrV4(), makeTLSConfig(t, "h3"), makeQUICConfig())
	if err != nil {
		t.Fatalf("H3 long-path dial failed: %v", err)
	}
	defer c.CloseWithError(0, "done")
	ctrl, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatalf("open H3 control stream failed: %v", err)
	}
	_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})

	makePath := func(n int) string {
		var b strings.Builder
		b.WriteByte('/')
		for i := 1; i < n; i++ {
			b.WriteByte(byte('a' + (i*7)%26))
		}
		return b.String()
	}
	get := func(path string, literalName bool) ([]byte, error) {
		qpack := []byte{0x00, 0x00, 0xD1, 0xD7, 0x50, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'}
		if literalName {
			qpack = appendQPACKStr(qpack, 0x20, 3, ":path") // literal field line, literal name
		} else {
			qpack = append(qpack, 0x51) // literal field line, static name ref 1 (:path)
		}
		qpack = appendQPACKStr(qpack, 0x00, 7, path)
		var frame []byte
		frame = appendQUICVarInt(frame, 0x01)
		frame = appendQUICVarInt(frame, uint64(len(qpack)))
		frame = append(frame, qpack...)
		s, sErr := c.OpenStreamSync(ctx)
		if sErr != nil {
			return nil, sErr
		}
		for off := 0; off < len(frame); off += 1100 {
			end := off + 1100
			if end > len(frame) {
				end = len(frame)
			}
			if _, wErr := s.Write(frame[off:end]); wErr != nil {
				return nil, wErr
			}
		}
		_ = s.Close()
		raw, rErr := io.ReadAll(s)
		if rErr != nil {
			return nil, rErr
		}
		return decodeH3DataFrames(raw)
	}

	for _, n := range []int{255, 256, 257, 1000, 4096, 8192} {
		for _, lit := range []bool{false, true} {
			p := makePath(n)
			body, gErr := get(p, lit)
			if gErr != nil {
				t.Fatalf("%d-byte path (literalName=%v) failed: %v", n, lit, gErr)
			}
			if want := "ECHO: " + p; string(body) != want {
				t.Fatalf("%d-byte path (literalName=%v) not preserved: got %d bytes, want %d", n, lit, len(body), len(want))
			}
		}
	}
	for _, n := range []int{8193, 12000} {
		for _, lit := range []bool{false, true} {
			body, gErr := get(makePath(n), lit)
			if gErr != nil || !bytes.HasPrefix(body, []byte("414")) {
				t.Fatalf("%d-byte path (literalName=%v) expected explicit 414, got err=%v body=%q", n, lit, gErr, body)
			}
		}
	}
	if body, gErr := get("/after-414", false); gErr != nil || string(body) != "ECHO: /after-414" {
		t.Fatalf("follow-up request after 414 failed: err=%v body=%q", gErr, body)
	}
}

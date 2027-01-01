package server

// tls_client_auth_test.go - the SBI listener built by New() enforces mutual TLS:
// a client certificate signed by sbi.tls.ca_file is required, and an incomplete
// TLS configuration is a start-up error. Ref: TS 33.501 §13.1.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/francurieses/claudia-5gc/nf/nrf/internal/config"
	"github.com/francurieses/claudia-5gc/nf/nrf/internal/registry"
)

// authCA is a throw-away CA able to sign leaf certificates.
type authCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newAuthCA(t *testing.T, cn string) *authCA {
	t.Helper()
	key := newAuthKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf returns a PEM certificate and key valid for server and client auth.
func (c *authCA) leaf(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	key := newAuthKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func writeAuthFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// newTLSAuthServer builds the server through New() with the given TLS files and
// returns it.
func newTLSAuthServer(t *testing.T, certFile, keyFile, caFile string) (*Server, error) {
	t.Helper()
	cfg := &config.Config{}
	cfg.SBI.TLS = config.TLS{CertFile: certFile, KeyFile: keyFile, CAFile: caFile}
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := New(cfg, registry.NewInMemory(lg), lg)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// startListener runs s.Start on a free loopback port and waits until it
// accepts connections. The server is stopped when the test ends.
func startListener(t *testing.T, s *Server) string {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	s.sbiSrv.Addr = addr
	s.metrics.Addr = "127.0.0.1:0"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(func() {
		shutCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		cancel()
		_ = s.Shutdown(shutCtx)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Start did not return")
		}
	})
	deadline := time.After(5 * time.Second)
	retry := time.NewTicker(10 * time.Millisecond)
	defer retry.Stop()
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return addr
		}
		select {
		case err := <-done:
			t.Fatalf("Start returned: %v", err)
		case <-deadline:
			t.Fatalf("not listening: %v", err)
		case <-retry.C:
		}
	}
}

// readAlert handshakes and reads without writing anything, so that the server's
// TLS alert is read deterministically (in TLS 1.3 a client certificate is
// refused after the client's handshake completes; an HTTP client may report its
// own write failure instead).
func readAlert(addr string, cfg *tls.Config) error {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"h2"}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	// An accepted connection yields the server's HTTP/2 SETTINGS (nil error).
	_, err = conn.Read(make([]byte, 1))
	return err
}

// TestSBIListener_ClientCertificate runs the server built by New() through
// Start() and checks the client certificate requirement on the wire.
func TestSBIListener_ClientCertificate(t *testing.T) {
	ca := newAuthCA(t, "test-ca")
	certPEM, keyPEM := ca.leaf(t, "server")
	s, err := newTLSAuthServer(t, writeAuthFile(t, "srv.crt", certPEM),
		writeAuthFile(t, "srv.key", keyPEM), writeAuthFile(t, "ca.crt", ca.pem))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var reached atomic.Int32
	next := s.sbiSrv.Handler
	s.sbiSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		next.ServeHTTP(w, r)
	})
	addr := startListener(t, s)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.pem)

	clientPair := func(issuer *authCA) *tls.Certificate {
		c, k := issuer.leaf(t, "client")
		pair, err := tls.X509KeyPair(c, k)
		if err != nil {
			t.Fatal(err)
		}
		return &pair
	}
	for _, tc := range []struct {
		name    string
		cert    *tls.Certificate
		refusal string // TLS alert text; empty when accepted
	}{
		{"no client certificate", nil, "tls: certificate required"},
		{"certificate of another CA", clientPair(newAuthCA(t, "other-ca")), "tls: unknown certificate authority"},
		{"certificate signed by ca_file", clientPair(ca), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var presented atomic.Bool
			cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
			if tc.cert != nil {
				// Present the certificate even when the server's accepted CA list
				// does not match it (Go clients would otherwise omit it).
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					presented.Store(true)
					return tc.cert, nil
				}
			}
			tr := &http2.Transport{TLSClientConfig: cfg}
			defer tr.CloseIdleConnections()
			before := reached.Load()
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).
				Get("https://" + addr + "/healthz")
			if resp != nil {
				defer func() { _ = resp.Body.Close() }()
			}
			if tc.refusal == "" {
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				if resp.ProtoMajor != 2 {
					t.Errorf("proto = %s, want HTTP/2", resp.Proto)
				}
				return
			}
			if err == nil {
				t.Fatalf("request accepted (status %d)", resp.StatusCode)
			}
			if alert := readAlert(addr, cfg); alert == nil || !strings.Contains(alert.Error(), tc.refusal) {
				t.Errorf("TLS error = %v, want %q", alert, tc.refusal)
			}
			if n := reached.Load() - before; n != 0 {
				t.Errorf("handler reached %d times", n)
			}
			if tc.cert != nil && !presented.Load() {
				t.Error("client certificate was never requested")
			}
		})
	}
}

// TestNew_TLSConfigErrors: an incomplete or unusable TLS configuration is a
// start-up error, never a silent downgrade.
func TestNew_TLSConfigErrors(t *testing.T) {
	ca := newAuthCA(t, "test-ca")
	certPEM, keyPEM := ca.leaf(t, "server")
	cert := writeAuthFile(t, "srv.crt", certPEM)
	key := writeAuthFile(t, "srv.key", keyPEM)
	caFile := writeAuthFile(t, "ca.crt", ca.pem)
	for _, tc := range []struct{ name, cert, key, ca, want string }{
		{"empty ca_file", cert, key, "", "read ca cert"},
		{"missing ca_file", cert, key, filepath.Join(t.TempDir(), "absent.crt"), "read ca cert"},
		{"ca_file without PEM certificate", cert, key, writeAuthFile(t, "junk.crt", []byte("junk")), "parse ca cert"},
		{"cert without key", cert, "", caFile, "cert_file and key_file must both be set"},
		{"key without cert", "", key, caFile, "cert_file and key_file must both be set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newTLSAuthServer(t, tc.cert, tc.key, tc.ca)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New error = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestLoadTLSConfig_CAErrors: the listener configuration itself rejects an
// unusable ca_file, independently of the SBI client New() builds first.
func TestLoadTLSConfig_CAErrors(t *testing.T) {
	certPEM, keyPEM := newAuthCA(t, "test-ca").leaf(t, "server")
	cert := writeAuthFile(t, "srv.crt", certPEM)
	key := writeAuthFile(t, "srv.key", keyPEM)
	for _, tc := range []struct{ name, ca, want string }{
		{"empty ca_file", "", "read CA cert"},
		{"missing ca_file", filepath.Join(t.TempDir(), "absent.crt"), "read CA cert"},
		{"ca_file without PEM certificate", writeAuthFile(t, "junk.crt", []byte("junk")), "no certs found in CA file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTLSConfig(config.TLS{CertFile: cert, KeyFile: key, CAFile: tc.ca})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

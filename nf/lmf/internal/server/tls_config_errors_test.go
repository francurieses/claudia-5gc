package server

// tls_config_errors_test.go - an incomplete or unusable SBI TLS configuration
// stops the LMF SBI server with an error; it never falls back to cleartext.
// Only an unset cert_file and key_file selects h2c (dev/test).
// Ref: TS 33.501 §13.1.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/francurieses/claudia-5gc/nf/lmf/internal/config"
)

// selfSignedFiles writes a throw-away self-signed certificate and its key.
func selfSignedFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lmf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemFile(t, "srv.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		pemFile(t, "srv.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func pemFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// startSBI builds the server and runs Start in the background. The returned
// channel delivers the error of New or Start; stop shuts the server down.
func startSBI(addr, certFile, keyFile, caFile string) (done <-chan error, stop func()) {
	cfg := &config.Config{}
	cfg.SBI.Address = addr
	cfg.SBI.TLS.CertFile, cfg.SBI.TLS.KeyFile, cfg.SBI.TLS.CAFile = certFile, keyFile, caFile
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	ch := make(chan error, 1)
	s := New(cfg, lg, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { ch <- s.Start(ctx) }()
	return ch, func() {
		cancel()
		shutCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = s.Shutdown(shutCtx)
	}
}

func TestStart_TLSConfigErrors(t *testing.T) {
	cert, key := selfSignedFiles(t)
	const bothSet = "cert_file and key_file must both be set"
	for _, tc := range []struct{ name, cert, key, ca, want string }{
		{"cert without key", cert, "", cert, bothSet},
		{"key without cert", "", key, cert, bothSet},
		{"empty ca_file", cert, key, "", "load CA"},
		{"missing ca_file", cert, key, filepath.Join(t.TempDir(), "absent.crt"), "load CA"},
		{"ca_file without PEM certificate", cert, key, pemFile(t, "junk.crt", []byte("junk")), "no PEM certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done, stop := startSBI("127.0.0.1:0", tc.cert, tc.key, tc.ca)
			defer stop()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error = %v, want %q", err, tc.want)
				}
			case <-time.After(3 * time.Second):
				t.Errorf("server is serving, want error %q", tc.want)
			}
		})
	}
}

// TestStart_NoTLSServesCleartext: the dev mode (no cert_file, no key_file) is
// unchanged.
func TestStart_NoTLSServesCleartext(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	done, stop := startSBI(addr, "", "", "")
	defer stop()
	deadline := time.After(5 * time.Second)
	retry := time.NewTicker(10 * time.Millisecond)
	defer retry.Stop()
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return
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

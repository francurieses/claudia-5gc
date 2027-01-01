package server

// notify_client_test.go - the SDM ModificationNotification callback must use
// mTLS built from the server TLS files (TS 33.501 §13.1, TS 29.503 §5.2.2.5.2).

import (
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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// failWriter forwards the "callback failed" log records to a channel.
type failWriter chan string

func (f failWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "callback failed") {
		select {
		case f <- string(p):
		default:
		}
	}
	return len(p), nil
}

// writePKI creates a CA and one leaf (server and client auth, 127.0.0.1) in
// t.TempDir() and returns the file paths.
func writePKI(t *testing.T) TLSConfig {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caKey, leafKey := newKey(), newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "udm"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return TLSConfig{
		CAFile:   write("ca.crt", "CERTIFICATE", caDER),
		CertFile: write("udm.crt", "CERTIFICATE", leafDER),
		KeyFile:  write("udm.key", "EC PRIVATE KEY", keyDER),
	}
}

func TestSDMNotifyCallbackUsesMTLS(t *testing.T) {
	files := writePKI(t)
	cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(files.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	type seen struct {
		proto    int
		verified int
	}
	got := make(chan seen, 1)
	amf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{proto: r.ProtoMajor, verified: len(r.TLS.VerifiedChains)}
		w.WriteHeader(http.StatusNoContent)
	}))
	amf.EnableHTTP2 = true
	amf.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}
	amf.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	amf.StartTLS()
	t.Cleanup(amf.Close)

	failed := make(failWriter, 1)
	s, err := New("127.0.0.1:0", "5G:mnc001.mcc001.3gppnetwork.org", files, sdmUDR{},
		slog.New(slog.NewJSONHandler(failed, nil)))
	if err != nil {
		t.Fatal(err)
	}
	do := func(path, body string) int {
		rec := httptest.NewRecorder()
		s.httpSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec.Code
	}
	if code := do("/nudm-sdm/v2/"+notifySUPI+"/sdm-subscriptions",
		`{"nfInstanceId":"amf-1","callbackReference":"`+amf.URL+`/cb","monitoredResourceUris":["https://u/x"]}`); code != http.StatusCreated {
		t.Fatalf("subscribe status %d", code)
	}
	if code := do("/nudm-mgmt/v1/"+notifySUPI+"/data-change", ""); code != http.StatusNoContent {
		t.Fatalf("data-change status %d", code)
	}
	select {
	case g := <-got:
		if g.verified == 0 || g.proto != 2 {
			t.Fatalf("callback %+v, want HTTP/2 with a verified client certificate", g)
		}
	case msg := <-failed:
		t.Fatalf("callback failed: %s", msg)
	case <-time.After(10 * time.Second):
		t.Fatal("no callback")
	}
}

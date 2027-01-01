package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"testing"
)

// The shipped config/dev.yaml must give callback URIs that peers can verify: the
// SMF dials the api_root host over TLS against the AMF certificate.
func TestDevConfigAPIRootMatchesCertificate(t *testing.T) {
	cfg, err := loadConfig("../../config/dev.yaml")
	if err != nil {
		t.Fatalf("load config/dev.yaml: %v", err)
	}
	u, err := url.Parse(cfg.SBI.APIRoot)
	if err != nil || u.Scheme != "https" {
		t.Fatalf("sbi.api_root = %q, want an https URI (%v)", cfg.SBI.APIRoot, err)
	}
	_, port, err := net.SplitHostPort(cfg.SBI.Address)
	if err != nil || u.Port() != port {
		t.Fatalf("sbi.api_root port = %q, want that of sbi.address %q (%v)", u.Port(), cfg.SBI.Address, err)
	}
	data, err := os.ReadFile("../../../../pki/amf.crt")
	if errors.Is(err, fs.ErrNotExist) {
		if u.Hostname() != "amf.5gc.local" {
			t.Fatalf("sbi.api_root host = %q, want amf.5gc.local", u.Hostname())
		}
		return
	}
	if err != nil {
		t.Fatalf("read pki/amf.crt: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("pki/amf.crt: no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse pki/amf.crt: %v", err)
	}
	if err := cert.VerifyHostname(u.Hostname()); err != nil {
		t.Fatalf("sbi.api_root host: %v", err)
	}
}

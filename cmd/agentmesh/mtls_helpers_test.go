package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/metrics"
	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
)

type tlsCert = tls.Certificate

// Sample agents of the built-in registry (trusted domain spiffe://agentmesh.io/).
const (
	tradingID = "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading"
	emailID   = "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email"
)

// testCA is a certificate authority generated in the test process.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue signs a leaf certificate carrying the given URI SANs.
func (ca *testCA) issue(t *testing.T, uris ...string) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test-leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	for _, u := range uris {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("parse uri: %v", err)
		}
		tmpl.URIs = append(tmpl.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("issue certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	return pair, certPEM, keyPEM
}

// startMTLSProxy starts the real Proxy with mutual TLS from certificate files
// (the server certificate and client CA both come from serverCA). The
// returned address is the listener.
func startMTLSProxy(t *testing.T, upstream string, serverCA *testCA, mode DeploymentMode, trustDomain string) string {
	t.Helper()
	dir := t.TempDir()
	_, certPEM, keyPEM := serverCA.issue(t)
	opts := mtlsOptions{
		Enabled:      true,
		CertFile:     filepath.Join(dir, "server.pem"),
		KeyFile:      filepath.Join(dir, "server.key"),
		ClientCAFile: filepath.Join(dir, "ca.pem"),
		TrustDomain:  trustDomain,
	}
	for path, data := range map[string][]byte{opts.CertFile: certPEM, opts.KeyFile: keyPEM, opts.ClientCAFile: serverCA.pem} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if _, err := validateMTLSOptions(mode, opts); err != nil {
		t.Fatalf("options: %v", err)
	}
	cfg, err := buildServerTLS(opts, nil)
	if err != nil {
		t.Fatalf("build TLS: %v", err)
	}
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("load policies: %v", err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	p := &Proxy{
		listenAddr:     addr,
		upstreamAddr:   upstream,
		parser:         parser.NewMCPParser(),
		policy:         engine,
		metrics:        metrics.GetMetrics(),
		mode:           mode,
		maxAgents:      10,
		requestTimeout: 60 * time.Second,
		maxMessageSize: defaultMaxMessageSize,
		agentConns:     make(map[string]int),
		tlsConfig:      cfg,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for i := 0; i < 100; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("proxy did not start listening")
	return ""
}

// dialTLS connects to the proxy as a TLS client. A nil cert presents none;
// otherwise the certificate is always presented, whatever the server asks.
func dialTLS(t *testing.T, addr string, serverCA *testCA, cert *tls.Certificate) *client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(serverCA.cert)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"}
	if cert != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	}
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &client{conn: conn, dec: json.NewDecoder(bufio.NewReader(conn))}
}

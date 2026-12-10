package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/arunsanna/agentmesh/pkg/identity"
	"github.com/rs/zerolog/log"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// handshakeTimeout bounds the TLS handshake of one client connection.
const handshakeTimeout = 10 * time.Second

// mtlsOptions holds the mutual TLS flags.
type mtlsOptions struct {
	Enabled        bool   // --mtls
	CertFile       string // --mtls-cert-file
	KeyFile        string // --mtls-key-file
	ClientCAFile   string // --mtls-client-ca-file
	TrustDomain    string // --mtls-trust-domain (optional restriction)
	InsecureNoMTLS bool   // --insecure-no-mtls
	SpiffeSocket   string // --spiffe-socket
}

func (o mtlsOptions) fileCount() int {
	n := 0
	for _, f := range []string{o.CertFile, o.KeyFile, o.ClientCAFile} {
		if f != "" {
			n++
		}
	}
	return n
}

// validateMTLSOptions checks the start-up rules. It returns a warning to log
// (empty if none) or an error that must stop the proxy. Gateway mode refuses
// to start unless mutual TLS is on or --insecure-no-mtls is given.
func validateMTLSOptions(mode DeploymentMode, o mtlsOptions) (warning string, err error) {
	if o.Enabled && o.InsecureNoMTLS {
		return "", errors.New("--mtls and --insecure-no-mtls cannot be used together")
	}
	if o.TrustDomain != "" {
		if _, err := spiffeid.TrustDomainFromString(o.TrustDomain); err != nil {
			return "", fmt.Errorf("invalid --mtls-trust-domain: %w", err)
		}
	}
	if !o.Enabled {
		if o.fileCount() > 0 || o.TrustDomain != "" {
			return "", errors.New("--mtls-cert-file, --mtls-key-file, --mtls-client-ca-file and --mtls-trust-domain need --mtls")
		}
		if mode == GatewayMode {
			if !o.InsecureNoMTLS {
				return "", errors.New("gateway mode requires --mtls so callers are authenticated; use --insecure-no-mtls to run without it (not recommended)")
			}
			return "Gateway mode runs without caller authentication (--insecure-no-mtls): agents are not told apart by identity", nil
		}
		return "", nil
	}
	switch n := o.fileCount(); {
	case n == 0 && o.SpiffeSocket == "":
		return "", errors.New("--mtls needs --spiffe-socket, or --mtls-cert-file, --mtls-key-file and --mtls-client-ca-file")
	case n > 0 && n < 3:
		return "", errors.New("--mtls-cert-file, --mtls-key-file and --mtls-client-ca-file must be given together")
	}
	return "", nil
}

// peerCheck is run on the client certificate during the handshake: the
// certificate must carry exactly one SPIFFE URI SAN and, when a trust domain
// is configured, belong to it.
func peerCheck(rawCerts [][]byte, trustDomain string) error {
	if len(rawCerts) == 0 {
		return errors.New("no client certificate")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return errors.New("unreadable client certificate")
	}
	id, err := identity.FromCertificate(leaf)
	if err != nil {
		return err
	}
	if trustDomain != "" && id.TrustDomain != trustDomain {
		return errors.New("client certificate is from another trust domain")
	}
	return nil
}

// buildServerTLS builds the listener TLS config. With certificate files the
// server certificate and client CA bundle come from them; otherwise both come
// from the SPIFFE Workload API source of idClient.
func buildServerTLS(o mtlsOptions, idClient *identity.Client) (*tls.Config, error) {
	var cfg *tls.Config
	if o.fileCount() == 3 {
		cert, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load server certificate: %w", err)
		}
		pemBytes, err := os.ReadFile(o.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("client CA bundle holds no certificate")
		}
		cfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}
	} else {
		if idClient == nil || idClient.X509Source() == nil {
			return nil, errors.New("the SPIFFE Workload API is not reachable (fail-closed)")
		}
		src := idClient.X509Source()
		authorizer := tlsconfig.AuthorizeAny()
		if o.TrustDomain != "" {
			td, err := spiffeid.TrustDomainFromString(o.TrustDomain)
			if err != nil {
				return nil, err
			}
			authorizer = tlsconfig.AuthorizeMemberOf(td)
		}
		cfg = tlsconfig.MTLSServerConfig(src, src, authorizer)
		cfg.MinVersion = tls.VersionTLS12
	}
	prev := cfg.VerifyPeerCertificate
	td := o.TrustDomain
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
		if prev != nil {
			if err := prev(rawCerts, chains); err != nil {
				return err
			}
		}
		return peerCheck(rawCerts, td)
	}
	return cfg, nil
}

// refusalReason maps a handshake error to a fixed metric label. It never
// includes certificate contents.
func refusalReason(err error) string {
	var unknown x509.UnknownAuthorityError
	msg := err.Error()
	switch {
	case strings.Contains(msg, "didn't provide a certificate"):
		return "no_certificate"
	case errors.As(err, &unknown), strings.Contains(msg, "unknown authority"), strings.Contains(msg, "unable to verify"):
		return "untrusted"
	case errors.Is(err, identity.ErrNoSPIFFEID), strings.Contains(msg, "trust domain"):
		return "bad_identity"
	}
	return "handshake_failed"
}

// handshake runs the server side TLS handshake on conn. On success it returns
// the TLS connection and the verified caller identity. On failure it logs
// (without certificate contents), counts the refusal and closes conn.
func (p *Proxy) handshake(ctx context.Context, conn net.Conn) (net.Conn, *identity.AgentIdentity, error) {
	tlsConn := tls.Server(conn, p.tlsConfig)
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	err := tlsConn.HandshakeContext(hctx)
	if err == nil {
		_ = conn.SetDeadline(time.Time{})
		peers := tlsConn.ConnectionState().PeerCertificates
		if len(peers) > 0 {
			var id *identity.AgentIdentity
			if id, err = identity.FromCertificate(peers[0]); err == nil {
				return tlsConn, id, nil
			}
		} else {
			err = errors.New("no client certificate")
		}
	}
	reason := refusalReason(err)
	log.Warn().Str("client", conn.RemoteAddr().String()).Str("reason", reason).Msg("Connection refused at mutual TLS handshake")
	if p.metrics != nil {
		p.metrics.RecordMTLSRefused(reason)
	}
	_ = conn.Close()
	return nil, nil, err
}

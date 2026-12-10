package identity

import (
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// ErrNoSPIFFEID is returned when a certificate does not carry exactly one
// valid SPIFFE URI SAN.
var ErrNoSPIFFEID = errors.New("certificate must carry exactly one SPIFFE URI SAN")

// FromCertificate builds the identity of a caller from its verified client
// certificate. The certificate must have exactly one URI SAN and it must be a
// valid SPIFFE ID; anything else is refused. The caller is attested because
// the certificate chain was verified during the TLS handshake.
func FromCertificate(cert *x509.Certificate) (*AgentIdentity, error) {
	if cert == nil || len(cert.URIs) != 1 {
		return nil, ErrNoSPIFFEID
	}
	id, err := spiffeid.FromURI(cert.URIs[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoSPIFFEID, err)
	}
	return &AgentIdentity{
		SPIFFEID:    id.String(),
		TrustDomain: id.TrustDomain().String(),
		WorkloadID:  extractWorkloadID(id.Path()),
		Attested:    true,
		Certificate: cert,
	}, nil
}

// X509Source returns the Workload API source, or nil when the client runs in
// mock mode (the socket was unreachable).
func (c *Client) X509Source() *workloadapi.X509Source {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.source
}

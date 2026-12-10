package identity

import (
	"crypto/x509"
	"net/url"
	"testing"
)

func certWithURIs(uris ...string) *x509.Certificate {
	c := &x509.Certificate{}
	for _, u := range uris {
		p, _ := url.Parse(u)
		c.URIs = append(c.URIs, p)
	}
	return c
}

func TestFromCertificate(t *testing.T) {
	id, err := FromCertificate(certWithURIs("spiffe://example.test/ns/a/sa/agent-one"))
	if err != nil {
		t.Fatalf("valid certificate refused: %v", err)
	}
	if id.SPIFFEID != "spiffe://example.test/ns/a/sa/agent-one" || id.TrustDomain != "example.test" || !id.Attested {
		t.Fatalf("unexpected identity %+v", id)
	}
	if id.WorkloadID == "" {
		t.Fatal("workload id must be set")
	}

	bad := map[string]*x509.Certificate{
		"nil":        nil,
		"no uri":     certWithURIs(),
		"two uris":   certWithURIs("spiffe://example.test/a", "spiffe://example.test/b"),
		"not spiffe": certWithURIs("https://example.test/a"),
	}
	for name, c := range bad {
		if _, err := FromCertificate(c); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
}

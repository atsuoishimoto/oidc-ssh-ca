package issuer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var testKeyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519}

func generateKey(t *testing.T, keyType string) crypto.Signer {
	t.Helper()
	var (
		key crypto.Signer
		err error
	)
	switch keyType {
	case ssh.KeyAlgoED25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case ssh.KeyAlgoMLDSA44Ed25519:
		key, err = ssh.GenerateCompositeKey(keyType)
	case ssh.KeyAlgoECDSA384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		t.Fatalf("unknown key type %q", keyType)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeCAKeyOfType(t *testing.T, keyType string) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(generateKey(t, keyType), "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca_key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestIssueKeyTypeCombinations covers every supported CA/client pairing,
// starting from a CA key file as an operator would supply it.
func TestIssueKeyTypeCombinations(t *testing.T) {
	for _, caType := range testKeyTypes {
		for _, clientType := range testKeyTypes {
			t.Run(caType+" signs "+clientType, func(t *testing.T) {
				ca, err := LoadCAKey(writeCAKeyOfType(t, caType), false)
				if err != nil {
					t.Fatalf("LoadCAKey: %v", err)
				}
				pub, err := ssh.NewPublicKey(generateKey(t, clientType).Public())
				if err != nil {
					t.Fatal(err)
				}
				client, err := ValidatePublicKey(string(ssh.MarshalAuthorizedKey(pub)), testKeyTypes)
				if err != nil {
					t.Fatalf("ValidatePublicKey: %v", err)
				}
				now := time.Now()
				out, _, err := Issue(ca, &Request{
					PublicKey:   client,
					KeyID:       "k",
					Principals:  []string{"deploy"},
					ValidAfter:  now.Add(-30 * time.Second),
					ValidBefore: now.Add(time.Minute),
				})
				if err != nil {
					t.Fatalf("Issue: %v", err)
				}
				parsed, _, _, _, err := ssh.ParseAuthorizedKey(out)
				if err != nil {
					t.Fatal(err)
				}
				cert, ok := parsed.(*ssh.Certificate)
				if !ok {
					t.Fatalf("not a certificate: %T", parsed)
				}
				if got := cert.Key.Type(); got != clientType {
					t.Errorf("certified key type = %q, want %q", got, clientType)
				}
				if got := cert.Signature.Format; got != caType {
					t.Errorf("signature format = %q, want %q", got, caType)
				}
				checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool {
					return string(k.Marshal()) == string(ca.PublicKey().Marshal())
				}}
				if !checker.IsUserAuthority(cert.SignatureKey) {
					t.Error("certificate is not signed by the CA key")
				}
				if err := checker.CheckCert("deploy", cert); err != nil {
					t.Errorf("CheckCert: %v", err)
				}
				if _, err := ValidatePublicKey(string(out), testKeyTypes); err == nil {
					t.Error("certificate must be rejected as a public key")
				}
			})
		}
	}
}

func TestLoadCAKeyRejectsOtherTypes(t *testing.T) {
	_, err := LoadCAKey(writeCAKeyOfType(t, ssh.KeyAlgoECDSA384), false)
	if err == nil || !strings.Contains(err.Error(), "are supported") {
		t.Fatalf("expected unsupported-type error, got %v", err)
	}
}

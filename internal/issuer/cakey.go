package issuer

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// Environment variables for the CA key source.
const (
	EnvKeyFile = "OIDC_SSH_CA_KEY_FILE"
	EnvKey     = "OIDC_SSH_CA_KEY"
)

// LoadCAKey resolves and parses the CA private key. Exactly one source
// must be set: the --ca-key-file flag, OIDC_SSH_CA_KEY_FILE, or
// OIDC_SSH_CA_KEY (the key material itself, for environments like
// Lambda where no file can be mounted). Zero or multiple sources is an
// error — there is no implicit precedence. The raw key bytes are not
// retained after parsing.
//
// skipPermCheck disables the file-permission guard (see readKeyFile). It
// exists only for callers that pass the key through a path the operating
// system already protects but that does not carry 0600 bits — notably a
// systemd LoadCredential file under /run/credentials, which systemd
// mounts read-only into the service's private namespace but exposes as
// mode 0440. It is wired to an explicit, documented
// --skip-key-permission-check flag; the default keeps the strict check.
func LoadCAKey(flagPath string, skipPermCheck bool) (Signer, error) {
	type source struct {
		name string
		load func() ([]byte, error)
	}
	var sources []source

	if flagPath != "" {
		sources = append(sources, source{"--ca-key-file", func() ([]byte, error) {
			return readKeyFile(flagPath, skipPermCheck)
		}})
	}
	if p := os.Getenv(EnvKeyFile); p != "" {
		sources = append(sources, source{EnvKeyFile, func() ([]byte, error) {
			return readKeyFile(p, skipPermCheck)
		}})
	}
	if v := os.Getenv(EnvKey); v != "" {
		sources = append(sources, source{EnvKey, func() ([]byte, error) {
			return []byte(v), nil
		}})
	}

	switch len(sources) {
	case 0:
		return nil, fmt.Errorf("CA key not configured: set exactly one of --ca-key-file, %s, or %s", EnvKeyFile, EnvKey)
	case 1:
		// ok
	default:
		names := make([]string, len(sources))
		for i, s := range sources {
			names[i] = s.name
		}
		return nil, fmt.Errorf("CA key configured from multiple sources %v: set exactly one", names)
	}

	pem, err := sources[0].load()
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	// Best-effort scrub: zero the PEM buffer as soon as parsing is done so
	// the raw key material does not linger in the heap until the GC reuses
	// it. The parsed private key necessarily lives on inside the signer,
	// and the OIDC_SSH_CA_KEY copy held by the process environment cannot
	// be scrubbed portably; this only narrows the window in which a heap
	// dump, core file, or swap contains the PEM alongside the parsed key.
	for i := range pem {
		pem[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("parse CA key from %s: %w", sources[0].name, err)
	}
	switch keyType := signer.PublicKey().Type(); keyType {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519:
		// ok
	default:
		return nil, fmt.Errorf("CA key from %s has type %s: only %s and %s are supported",
			sources[0].name, keyType, ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519)
	}
	return NewMemorySigner(signer), nil
}

// readKeyFile reads a key file, refusing files readable by group or
// other (must be 0600 or stricter) unless skipPermCheck is set. The
// regular-file check always runs.
//
// The file is opened exactly once and all checks run on the open
// descriptor (fstat), so the regular-file and permission checks apply to
// the same file whose bytes are returned — a path swap between check and
// read cannot substitute different content (no TOCTOU window). Symlinks
// are still followed on open, as before; the checks then apply to the
// resolved target actually read.
//
// O_NONBLOCK makes the open itself non-blocking: without it, opening a
// FIFO read-only blocks until a writer appears, so a path that names a
// FIFO would hang startup instead of reaching the regular-file check.
// Regular files ignore O_NONBLOCK, so reads below are unaffected.
func readKeyFile(path string, skipPermCheck bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("CA key file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("CA key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CA key file %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); !skipPermCheck && perm&0o077 != 0 {
		return nil, fmt.Errorf("CA key file %s has permissions %04o: must not be accessible by group/other (chmod 0600)", path, perm)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("CA key file: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("CA key file is empty")
	}
	return data, nil
}

// Fingerprint returns the SHA256 fingerprint of the CA public key. This
// is the only key-related value that may appear in logs.
func Fingerprint(s Signer) string {
	return ssh.FingerprintSHA256(s.PublicKey())
}

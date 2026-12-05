package wgconf

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// ValidKey reports whether s is a WireGuard key as wg itself takes one:
// the canonical standard base64 of exactly 32 bytes, 44 characters ending
// in "=", with nothing before or after. wglink checks every key it is
// given with this, wherever it comes from: a node, the state file, a
// peer's config or wglink.yaml.
//
// Go's base64 decoder is laxer than wg in two ways that this rules out: it
// skips carriage returns and newlines, and without Strict it ignores the
// unused low bits of the last character, so that several strings decode to
// the same 32 bytes while wg refuses all but one ("Key is not the correct
// length or format").
func ValidKey(s string) bool {
	if len(s) != 44 {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s
}

// GenerateKey makes a key pair the way wg genkey and wg pubkey do. wglink
// only does this for manual nodes, which it can't reach to do it there.
func GenerateKey() (private, public string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = b[31]&127 | 64
	private = base64.StdEncoding.EncodeToString(b[:])
	public, err = PublicKey(private)
	return private, public, err
}

// GeneratePSK makes a preshared key the way wg genpsk does.
func GeneratePSK() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

// PSKHash identifies a preshared key without revealing it, as nodes do when
// they report the keys they have.
func PSKHash(key string) string {
	sum := sha256.Sum256([]byte(key + "\n"))
	return hex.EncodeToString(sum[:])
}

// PublicKey derives the public key for a base64 private key.
func PublicKey(private string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(private)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// WithPrivateKey adds a PrivateKey line after [Interface], as nodes do when
// they write a config.
func WithPrivateKey(text []byte, key string) []byte {
	head, rest, ok := bytes.Cut(text, []byte("[Interface]\n"))
	if !ok {
		return text
	}
	var b bytes.Buffer
	b.Write(head)
	b.WriteString("[Interface]\nPrivateKey = " + key + "\n")
	b.Write(rest)
	return b.Bytes()
}

// WithPresharedKeys fills in "PresharedKey = @peer" placeholders, as nodes
// do when they write a config.
func WithPresharedKeys(text []byte, psks map[string]string) []byte {
	lines := bytes.SplitAfter(text, []byte("\n"))
	for i, l := range lines {
		peer, ok := bytes.CutPrefix(bytes.TrimRight(l, "\n"), []byte("PresharedKey = @"))
		if key, found := psks[string(peer)]; ok && found {
			lines[i] = []byte("PresharedKey = " + key + "\n")
		}
	}
	return bytes.Join(lines, nil)
}

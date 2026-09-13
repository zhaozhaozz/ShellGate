// Package secret encrypts saved connection credentials with a per-installation
// master key (data/master.key, mode 0600). Agents never get an API that
// returns decrypted material; only the SSH connector inside the server uses it.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type Box struct{ key []byte }

// Open loads or creates the master key.
func Open(dataDir string) (*Box, error) {
	p := filepath.Join(dataDir, "master.key")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(hex.EncodeToString(k)), 0o600); err != nil {
			return nil, err
		}
		return &Box{key: k}, nil
	}
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(string(trim(b)))
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("master.key is corrupt")
	}
	return &Box{key: k}, nil
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

func (b *Box) Seal(plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(b.key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, g.Seal(nil, nonce, plain, nil)...), nil
}

func (b *Box) Unseal(sealed []byte) ([]byte, error) {
	blk, err := aes.NewCipher(b.key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize() {
		return nil, errors.New("sealed credential too short")
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], nil)
}

// Token helpers shared by grants and the UI password.

// NewToken returns a random token with the given prefix and its hash.
func NewToken(prefix string) (token, hash string) {
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token = prefix + base64.RawURLEncoding.EncodeToString(raw)
	return token, Hash(token)
}

func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func Equal(hash, candidate string) bool {
	return subtle.ConstantTimeCompare([]byte(hash), []byte(Hash(candidate))) == 1
}

// RandomID returns a short random identifier with a prefix ("ses_", "op_" ...).
func RandomID(prefix string) string {
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	return prefix + hex.EncodeToString(raw)
}

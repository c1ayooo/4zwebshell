package webshell

// 4zrcin addition (not part of the 4zreco package).

// Sealer seals a shell credential for ledger storage. The sealing key is
// derived from the instance's signing secret: rotating that secret makes every
// stored credential unreadable, which surfaces as an error on the next
// operation (re-register the shell) instead of a silent fallback.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
)

const sealLabel = "4zrcin-webshell-secret"

// Sealer holds the derived sealing key.
type Sealer struct{ key []byte }

// NewSealer derives the sealing key from the instance's signing secret. An
// empty secret yields a sealer that is not Ready: sealing under a key anyone
// can derive is worse than refusing to register.
func NewSealer(instanceSecret []byte) Sealer {
	if len(instanceSecret) == 0 {
		return Sealer{}
	}
	mac := hmac.New(sha256.New, instanceSecret)
	mac.Write([]byte(sealLabel))
	return Sealer{key: mac.Sum(nil)}
}

// Ready reports whether the sealer holds a key.
func (s Sealer) Ready() bool { return len(s.key) == 32 }

// Seal encrypts a credential; the result is base64 ciphertext safe to store.
func (s Sealer) Seal(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plaintext, nil)), nil
}

// Open reverses Seal.
func (s Sealer) Open(sealed string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("封存数据损坏")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

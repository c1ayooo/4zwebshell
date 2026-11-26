package webshell

import (
	"bytes"
	"strings"
	"testing"
)

func TestSealerRoundTrip(t *testing.T) {
	s := NewSealer([]byte("instance-secret"))
	for _, plaintext := range [][]byte{[]byte("a webshell key"), {0x00, 0xff, 0x10}, {}} {
		sealed, err := s.Seal(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sealed, string(plaintext)) && len(plaintext) > 4 {
			t.Fatalf("sealed form leaks the plaintext: %q", sealed)
		}
		opened, err := s.Open(sealed)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatalf("round trip = %q, %v", opened, err)
		}
	}
}

// The sealing key follows the instance secret, so a restart opens what the
// previous process sealed, and a rotated secret makes old rows unreadable
// instead of returning something wrong.
func TestSealerFollowsTheInstanceSecret(t *testing.T) {
	before := NewSealer([]byte("secret-one"))
	afterRestart := NewSealer([]byte("secret-one"))
	rotated := NewSealer([]byte("secret-two"))

	sealed, err := before.Seal([]byte("key material"))
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := afterRestart.Open(sealed); err != nil || string(opened) != "key material" {
		t.Fatalf("a restart could not open a stored credential: %q, %v", opened, err)
	}
	if _, err := rotated.Open(sealed); err == nil {
		t.Fatal("a different instance secret opened the ciphertext")
	}
}

func TestSealerRejectsDamagedCiphertext(t *testing.T) {
	s := NewSealer([]byte("instance-secret"))
	sealed, err := s.Seal([]byte("key material"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "not base64!", "AAAA", sealed[:len(sealed)-4] + "AAAA"} {
		if _, err := s.Open(bad); err == nil {
			t.Fatalf("opened a damaged seal: %q", bad)
		}
	}
}

// A missing instance secret must refuse to seal, not seal under a key anyone
// can derive.
func TestSealerWithoutASecretIsNotReady(t *testing.T) {
	s := NewSealer(nil)
	if s.Ready() {
		t.Fatal("an empty secret produced a ready sealer")
	}
	if _, err := s.Seal([]byte("key material")); err == nil {
		t.Fatal("a sealer without a key sealed something")
	}
	if !NewSealer([]byte("instance-secret")).Ready() {
		t.Fatal("a real secret did not produce a ready sealer")
	}
}

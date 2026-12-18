package dkim2model

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
)

// TestP384Custody verifies independent SPKI decoding and strict wire encoding.
func TestP384Custody(t *testing.T) {
	const alg Algorithm = "nistp384-sha384"
	pair, err := GenerateKeyPair(alg, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pair.Close() }()
	spki := pair.PublicSPKIDER()
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		t.Fatal("wrong curve")
	}
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 97 || raw[0] != 4 || !bytes.Equal(raw, pair.DNSPublicKeyBytes()) || !DNSPublicKeyMatchesSPKI(alg, spki, raw) {
		t.Fatal("wrong point")
	}
	record, err := DNSKeyRecord(alg, raw)
	if err != nil || record != "v=DKIM1; k=nistp384; p="+base64.StdEncoding.EncodeToString(raw) {
		t.Fatal("wrong record")
	}
	for _, bad := range [][]byte{raw[:96], spki, append([]byte{4}, make([]byte, 96)...)} {
		if _, err := DNSKeyRecord(alg, bad); err == nil {
			t.Fatal("accepted malformed point")
		}
	}
	other, err := GenerateKeyPair(alg, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	der := pair.PrivatePKCS8DER()
	defer clear(der)
	if _, err := NewKeyPair(alg, der, other.PublicSPKIDER()); err == nil {
		t.Fatal("accepted mismatched key")
	}
}

// TestNewSigningPolicy checks generation independently of history decoding.
func TestNewSigningPolicy(t *testing.T) {
	if DefaultRSABits < 3072 {
		t.Fatal("weak RSA default")
	}
	if _, err := GenerateRSAKeyPair(2048, nil); err == nil {
		t.Fatal("weak RSA generation")
	}
	if _, err := DNSKeyRecord(AlgorithmMLDSA44, []byte{1}); err == nil {
		t.Fatal("short ML-DSA key")
	}
}

// TestLegacyRSAReadOnly preserves older public history without reauthorizing signing.
func TestLegacyRSAReadOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	defer clearPrivateKey(key)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCredential(1, "profile", "old", AlgorithmRSASHA256, spki, "old-handle")
	if err != nil || c.SigningAllowed() || !c.MatchesDNSPublicKeyBytes(spki) {
		t.Fatal("legacy policy mismatch", err)
	}
}

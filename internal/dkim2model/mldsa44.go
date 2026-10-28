package dkim2model

// Pure FIPS 204 ML-DSA-44 key custody for the DKIM2 "mldsa44" algorithm.
//
// Private keys use the seed-only PKCS#8 form that Go's crypto/x509 produces
// for *mldsa.PrivateKey (OID 2.16.840.1.101.3.4.3.17, privateKey = [0]
// IMPLICIT OCTET STRING of the 32-byte seed). Public keys use the PKIX
// SubjectPublicKeyInfo of the same OID, and DNS p= carries the raw 1312-byte
// FIPS 204 public-key encoding. Signing, including the DKIM2 context string,
// is owned by the signer and is not performed here.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
)

// MLDSA44PublicKeyBytes is the raw DNS p= size of an mldsa44 key: the FIPS 204
// ML-DSA-44 public-key encoding.
const MLDSA44PublicKeyBytes = mldsa.MLDSA44PublicKeySize

// GenerateMLDSA44KeyPair creates one ML-DSA-44 key from a 32-byte seed read
// from random (crypto/rand when nil) and returns it in canonical seed-only
// PKCS#8, SPKI, and raw DNS forms. Reading the seed from the injected reader
// keeps generation deterministic for tests, exactly like the other
// algorithms. The expanded key is owned by crypto/mldsa and cannot be zeroed;
// the seed and the encoded private DER are cleared.
func GenerateMLDSA44KeyPair(random io.Reader) (*KeyPair, error) {
	if random == nil {
		random = rand.Reader
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	defer clear(seed)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, fmt.Errorf("generate ML-DSA-44 key: %w", err)
	}
	if allZero(seed) {
		return nil, ErrInvalid
	}
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, ErrInvalid
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-44 private key: %w", err)
	}
	defer clear(privateDER)
	publicDER, err := x509.MarshalPKIXPublicKey(private.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-44 public key: %w", err)
	}
	defer clear(publicDER)
	return NewKeyPair(AlgorithmMLDSA44, privateDER, publicDER)
}

// validateMLDSA44Relationship proves that a parsed private key is a nonzero
// seed ML-DSA-44 key whose derived public key equals the parsed SPKI key, and
// returns the raw 1312-byte DNS p= bytes. The caller has already proven that
// both DER encodings are canonical, which also pins the seed-only form and
// the ML-DSA-44 OID.
func validateMLDSA44Relationship(algorithm Algorithm, private *mldsa.PrivateKey, public any) ([]byte, error) {
	typedPublic, ok := public.(*mldsa.PublicKey)
	if !ok || private == nil || private.PublicKey().Parameters() != mldsa.MLDSA44() ||
		!private.PublicKey().Equal(typedPublic) {
		return nil, ErrInvalid
	}
	seed := private.Bytes()
	defer clear(seed)
	if len(seed) != mldsa.PrivateKeySize || allZero(seed) {
		return nil, ErrInvalid
	}
	return mldsa44DNSPublicBytes(algorithm, typedPublic)
}

// mldsa44DNSPublicBytes returns the raw DNS p= bytes of an already canonical
// ML-DSA-44 SPKI public key.
func mldsa44DNSPublicBytes(algorithm Algorithm, public *mldsa.PublicKey) ([]byte, error) {
	if algorithm != AlgorithmMLDSA44 || public == nil || public.Parameters() != mldsa.MLDSA44() {
		return nil, ErrInvalid
	}
	raw := public.Bytes()
	if len(raw) != MLDSA44PublicKeyBytes {
		return nil, ErrInvalid
	}
	return bytes.Clone(raw), nil
}

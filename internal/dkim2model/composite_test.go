package dkim2model

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// lampsCompositeVector is the subset of the LAMPS known-answer vector used here.
type lampsCompositeVector struct {
	PublicKey  string `json:"pk"`
	PrivatePK8 string `json:"sk_pkcs8"`
}

// storedCompositeKeyPairForTest builds one mldsa44-ed25519-sha512 key in the
// exact encoding an earlier release stored in LDAP. Production code can no
// longer generate the retired algorithm; fixtures need it to model a current
// generation that still holds composite credentials.
func storedCompositeKeyPairForTest(t *testing.T) *KeyPair {
	t.Helper()
	seeds := make([]byte, compositePrivateKeyBytes)
	if _, err := rand.Read(seeds); err != nil {
		t.Fatal(err)
	}
	raw, err := compositePublicFromSeeds(seeds)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := NewKeyPair(AlgorithmMLDSA44Ed25519SHA512,
		append(bytes.Clone(compositePKCS8Prefix), seeds...), append(bytes.Clone(compositeSPKIPrefix), raw...))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// fixtureKeyPair returns a fresh key of any recognized algorithm: generated
// for RSA and Ed25519, and built in the stored encoding for the retired
// composite algorithm.
func fixtureKeyPair(t *testing.T, algorithm Algorithm) (*KeyPair, error) {
	t.Helper()
	if algorithm.Retired() {
		return storedCompositeKeyPairForTest(t), nil
	}
	return GenerateKeyPair(algorithm, DefaultRSABits, nil)
}

// TestCompositeKeyPairMatchesLAMPSKnownAnswer proves the transitional parser
// still decodes stored id-MLDSA44-Ed25519-SHA512 PKCS#8 keys and derives the
// LAMPS vector public key.
func TestCompositeKeyPairMatchesLAMPSKnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("testdata/lamps/lamps-mldsa44-ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector lampsCompositeVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	public, err := base64.StdEncoding.DecodeString(vector.PublicKey)
	if err != nil || len(public) != CompositePublicKeyBytes {
		t.Fatalf("vector public key length = %d, error = %v", len(public), err)
	}
	private, err := base64.StdEncoding.DecodeString(vector.PrivatePK8)
	if err != nil {
		t.Fatal(err)
	}
	spki := append(bytes.Clone(compositeSPKIPrefix), public...)
	pair, err := NewKeyPair(AlgorithmMLDSA44Ed25519SHA512, private, spki)
	if err != nil {
		t.Fatalf("NewKeyPair(LAMPS vector) error = %v", err)
	}
	defer func() { _ = pair.Close() }()
	if !bytes.Equal(pair.DNSPublicKeyBytes(), public) {
		t.Fatal("derived DNS public key differs from the vector")
	}
	dns, err := canonicalDNSPublicBytes(AlgorithmMLDSA44Ed25519SHA512, spki)
	if err != nil || !bytes.Equal(dns, public) {
		t.Fatalf("canonicalDNSPublicBytes() error = %v", err)
	}
	other := bytes.Clone(public)
	other[len(other)-1] ^= 0x01
	if _, err := NewKeyPair(AlgorithmMLDSA44Ed25519SHA512, private, append(bytes.Clone(compositeSPKIPrefix), other...)); err == nil {
		t.Fatal("NewKeyPair accepted a public key the seeds do not derive")
	}
}

// TestRetiredCompositeIsParsedButNeverGenerated proves the transitional
// boundary: stored composite keys still parse strictly and reject malformed
// encodings, while key generation refuses the retired algorithm.
func TestRetiredCompositeIsParsedButNeverGenerated(t *testing.T) {
	if pair, err := GenerateKeyPair(AlgorithmMLDSA44Ed25519SHA512, 0, rand.Reader); err == nil || pair != nil {
		t.Fatal("GenerateKeyPair generated the retired composite algorithm")
	}
	pair := storedCompositeKeyPairForTest(t)
	defer func() { _ = pair.Close() }()
	private := pair.PrivatePKCS8DER()
	public := pair.PublicSPKIDER()
	if len(private) != len(compositePKCS8Prefix)+64 || len(public) != len(compositeSPKIPrefix)+CompositePublicKeyBytes ||
		len(pair.DNSPublicKeyBytes()) != CompositePublicKeyBytes {
		t.Fatal("stored composite encodings have the wrong shape")
	}
	for _, test := range []struct {
		name      string
		algorithm Algorithm
		private   []byte
		public    []byte
	}{
		{"trailing private byte", AlgorithmMLDSA44Ed25519SHA512, append(bytes.Clone(private), 0), public},
		{"trailing public byte", AlgorithmMLDSA44Ed25519SHA512, private, append(bytes.Clone(public), 0)},
		{"composite as ed25519", AlgorithmEd25519SHA256, private, public},
		{"zero seeds", AlgorithmMLDSA44Ed25519SHA512, append(bytes.Clone(compositePKCS8Prefix), make([]byte, 64)...), public},
	} {
		if _, err := NewKeyPair(test.algorithm, test.private, test.public); err == nil {
			t.Fatalf("%s accepted", test.name)
		}
	}
	ed, err := GenerateKeyPair(AlgorithmEd25519SHA256, 0, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ed.Close() }()
	if _, err := canonicalDNSPublicBytes(AlgorithmMLDSA44Ed25519SHA512, ed.PublicSPKIDER()); err == nil {
		t.Fatal("Ed25519 SPKI accepted as composite")
	}
}

// TestAlgorithmVocabularyRetiresComposite pins the closed vocabulary: the
// composite stays known and ordered for stored data, is retired, and is
// rejected by every requested-set check; its stored records keep their exact
// DNS rendering.
func TestAlgorithmVocabularyRetiresComposite(t *testing.T) {
	if !AlgorithmMLDSA44Ed25519SHA512.Known() || !AlgorithmMLDSA44Ed25519SHA512.Retired() ||
		AlgorithmMLDSA44Ed25519SHA512.Generatable() {
		t.Fatal("composite is not a known retired algorithm")
	}
	for _, algorithm := range []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256} {
		if !algorithm.Known() || algorithm.Retired() || !algorithm.Generatable() {
			t.Fatalf("%s is not generatable", algorithm)
		}
	}
	if Algorithm("unknown").Known() || Algorithm("unknown").Generatable() || Algorithm("unknown").Retired() {
		t.Fatal("unknown algorithm recognized")
	}
	if parsed, err := ParseAlgorithm(string(AlgorithmMLDSA44Ed25519SHA512)); err != nil || parsed != AlgorithmMLDSA44Ed25519SHA512 {
		t.Fatal("stored composite algorithm value no longer parses")
	}
	if MaxCredentialsPerProfile != 3 {
		t.Fatalf("MaxCredentialsPerProfile = %d", MaxCredentialsPerProfile)
	}
	want := []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512}
	shuffled := []Algorithm{AlgorithmMLDSA44Ed25519SHA512, AlgorithmRSASHA256, AlgorithmEd25519SHA256}
	slices.SortFunc(shuffled, CompareAlgorithms)
	if !slices.Equal(shuffled, want) || CompareAlgorithms("unknown", AlgorithmMLDSA44Ed25519SHA512) <= 0 {
		t.Fatalf("CompareAlgorithms order = %v", shuffled)
	}
	for _, requested := range [][]Algorithm{
		{AlgorithmMLDSA44Ed25519SHA512},
		want,
		{AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512},
	} {
		if _, err := canonicalAlgorithmSet(requested); err == nil {
			t.Fatalf("requested set %v with the retired algorithm accepted", requested)
		}
	}
	if set, err := canonicalAlgorithmSet([]Algorithm{AlgorithmEd25519SHA256, AlgorithmRSASHA256}); err != nil ||
		!slices.Equal(set, want[:2]) {
		t.Fatalf("canonicalAlgorithmSet(both) = %v, %v", set, err)
	}

	record, err := DNSKeyRecord(AlgorithmMLDSA44Ed25519SHA512, []byte{1, 2, 3})
	if err != nil || record != "v=DKIM1; k=mldsa44-ed25519-sha512; p=AQID" {
		t.Fatalf("stored composite record = %q, %v", record, err)
	}
	record, err = DNSKeyRecord(AlgorithmEd25519SHA256, []byte{1, 2, 3})
	if err != nil || record != "v=DKIM1; k=ed25519; h=sha256; p=AQID" {
		t.Fatalf("ed25519 record = %q, %v", record, err)
	}
	for keyType, algorithm := range map[string]Algorithm{
		"rsa": AlgorithmRSASHA256, "ed25519": AlgorithmEd25519SHA256,
		"mldsa44-ed25519-sha512": AlgorithmMLDSA44Ed25519SHA512,
	} {
		if got, ok := AlgorithmForDNSKeyType(keyType, true); !ok || got != algorithm {
			t.Fatalf("AlgorithmForDNSKeyType(%q) = %q", keyType, got)
		}
	}
	if _, ok := AlgorithmForDNSKeyType("MLDSA44-ED25519-SHA512", true); ok {
		t.Fatal("non-canonical key type accepted")
	}
	if !AlgorithmMLDSA44Ed25519SHA512.DNSHashAllowed("", false) ||
		AlgorithmMLDSA44Ed25519SHA512.DNSHashAllowed("sha256", true) ||
		!AlgorithmRSASHA256.DNSHashAllowed("sha256", true) {
		t.Fatal("DNSHashAllowed vocabulary drifted")
	}
	if _, err := DNSKeyRecord("unknown", []byte{1}); err == nil || strings.Contains(record, "unknown") {
		t.Fatal("unknown algorithm rendered")
	}
}

package dkim2model

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// allAlgorithms is the RSA, Ed25519, and ML-DSA-44 set requested by
// --keytype all.
var allAlgorithms = []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44}

// mldsa44PKCS8SeedPrefix is the exact DER prefix of a seed-only ML-DSA-44
// PKCS#8 OneAsymmetricKey: version 0, AlgorithmIdentifier with OID
// 2.16.840.1.101.3.4.3.17 and absent parameters, and a privateKey OCTET STRING
// holding the [0] IMPLICIT 32-byte seed. It is written out independently of
// crypto/x509 to pin the dkim2d custody contract.
var mldsa44PKCS8SeedPrefix = []byte{
	0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
	0x03, 0x11, 0x04, 0x22, 0x80, 0x20,
}

// mldsa44SPKIPrefix is the exact DER prefix of an ML-DSA-44 PKIX
// SubjectPublicKeyInfo whose BIT STRING holds the raw 1312-byte public key.
var mldsa44SPKIPrefix = []byte{
	0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
	0x11, 0x03, 0x82, 0x05, 0x21, 0x00,
}

// fixedByteReader returns one constant byte for every read.
type fixedByteReader byte

// Read fills buffer with the constant byte.
func (r fixedByteReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = byte(r)
	}
	return len(buffer), nil
}

// TestGenerateMLDSA44KeyPairUsesExactSeedOnlyEncodings proves generation from
// an injected seed: seed-only PKCS#8 with the ML-DSA-44 OID, canonical PKIX
// SPKI, and the raw 1312-byte FIPS 204 public key as DNS p= bytes.
func TestGenerateMLDSA44KeyPairUsesExactSeedOnlyEncodings(t *testing.T) {
	pair, err := GenerateKeyPair(AlgorithmMLDSA44, 0, fixedByteReader(0x42))
	if err != nil {
		t.Fatalf("GenerateKeyPair(mldsa44) error = %v", err)
	}
	defer func() { _ = pair.Close() }()
	seed := bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize)
	expected, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatal(err)
	}
	private := pair.PrivatePKCS8DER()
	if !bytes.Equal(private, append(bytes.Clone(mldsa44PKCS8SeedPrefix), seed...)) {
		t.Fatal("private PKCS#8 is not the exact seed-only ML-DSA-44 encoding")
	}
	marshaled, err := x509.MarshalPKCS8PrivateKey(expected)
	if err != nil || !bytes.Equal(marshaled, private) {
		t.Fatal("private PKCS#8 differs from crypto/x509 MarshalPKCS8PrivateKey")
	}
	raw := expected.PublicKey().Bytes()
	if len(raw) != MLDSA44PublicKeyBytes || MLDSA44PublicKeyBytes != 1312 {
		t.Fatalf("raw public key length = %d", len(raw))
	}
	public := pair.PublicSPKIDER()
	spki, err := x509.MarshalPKIXPublicKey(expected.PublicKey())
	if err != nil || !bytes.Equal(public, spki) || !bytes.Equal(public, append(bytes.Clone(mldsa44SPKIPrefix), raw...)) {
		t.Fatal("public SPKI is not the exact ML-DSA-44 PKIX encoding")
	}
	if !bytes.Equal(pair.DNSPublicKeyBytes(), raw) || pair.Algorithm() != AlgorithmMLDSA44 {
		t.Fatal("DNS public bytes are not the raw FIPS 204 encoding")
	}
	dns, err := canonicalDNSPublicBytes(AlgorithmMLDSA44, public)
	if err != nil || !bytes.Equal(dns, raw) {
		t.Fatalf("canonicalDNSPublicBytes(mldsa44) error = %v", err)
	}
	record, err := DNSKeyRecord(AlgorithmMLDSA44, dns)
	encoded := base64.StdEncoding.EncodeToString(raw)
	if err != nil || len(encoded) != 1752 || record != "v=DKIM1; k=mldsa44; p="+encoded {
		t.Fatalf("mldsa44 record length=%d error=%v", len(record), err)
	}
	reparsed, err := NewKeyPair(AlgorithmMLDSA44, private, public)
	if err != nil || !reparsed.Equivalent(pair) {
		t.Fatalf("stored mldsa44 key does not round-trip: %v", err)
	}
	_ = reparsed.Close()

	other, err := GenerateKeyPair(AlgorithmMLDSA44, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if bytes.Equal(other.PublicSPKIDER(), public) {
		t.Fatal("crypto/rand generation repeated the fixed seed")
	}
}

// TestMLDSA44KeyPairRejectsMalformedCustody proves strict PKCS#8, SPKI, and
// seed validation: trailing bytes, non-seed private forms, zero or failing
// seeds, mismatched public keys, other parameter sets, and algorithm
// confusion all fail closed.
func TestMLDSA44KeyPairRejectsMalformedCustody(t *testing.T) {
	pair, err := GenerateKeyPair(AlgorithmMLDSA44, 0, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pair.Close() }()
	private := pair.PrivatePKCS8DER()
	public := pair.PublicSPKIDER()
	other, err := GenerateKeyPair(AlgorithmMLDSA44, 0, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	ed, err := GenerateKeyPair(AlgorithmEd25519SHA256, 0, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ed.Close() }()
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	private65, err := x509.MarshalPKCS8PrivateKey(mldsa65)
	if err != nil {
		t.Fatal(err)
	}
	public65, err := x509.MarshalPKIXPublicKey(mldsa65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	zeroSeed := make([]byte, mldsa.PrivateKeySize)
	zeroKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), zeroSeed)
	if err != nil {
		t.Fatal(err)
	}
	zeroPublic, err := x509.MarshalPKIXPublicKey(zeroKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	expandedTag := bytes.Clone(private)
	expandedTag[len(mldsa44PKCS8SeedPrefix)-2] = 0x04
	for _, test := range []struct {
		name      string
		algorithm Algorithm
		private   []byte
		public    []byte
	}{
		{"trailing private byte", AlgorithmMLDSA44, append(bytes.Clone(private), 0), public},
		{"trailing public byte", AlgorithmMLDSA44, private, append(bytes.Clone(public), 0)},
		{"semi-expanded private tag", AlgorithmMLDSA44, expandedTag, public},
		{"zero seed", AlgorithmMLDSA44, append(bytes.Clone(mldsa44PKCS8SeedPrefix), zeroSeed...), zeroPublic},
		{"mismatched public key", AlgorithmMLDSA44, private, other.PublicSPKIDER()},
		{"ml-dsa-65 key", AlgorithmMLDSA44, private65, public65},
		{"mldsa44 as ed25519", AlgorithmEd25519SHA256, private, public},
		{"mldsa44 as composite", AlgorithmMLDSA44Ed25519SHA512, private, public},
		{"ed25519 as mldsa44", AlgorithmMLDSA44, ed.PrivatePKCS8DER(), ed.PublicSPKIDER()},
	} {
		if _, err := NewKeyPair(test.algorithm, test.private, test.public); err == nil {
			t.Fatalf("%s accepted", test.name)
		}
	}
	for _, test := range []struct {
		name      string
		algorithm Algorithm
		public    []byte
	}{
		{"ed25519 SPKI as mldsa44", AlgorithmMLDSA44, ed.PublicSPKIDER()},
		{"ml-dsa-65 SPKI as mldsa44", AlgorithmMLDSA44, public65},
		{"mldsa44 SPKI as ed25519", AlgorithmEd25519SHA256, public},
		{"mldsa44 SPKI as composite", AlgorithmMLDSA44Ed25519SHA512, public},
	} {
		if _, err := canonicalDNSPublicBytes(test.algorithm, test.public); err == nil {
			t.Fatalf("%s accepted", test.name)
		}
	}
	if !DNSPublicKeyMatchesSPKI(AlgorithmMLDSA44, public, pair.DNSPublicKeyBytes()) ||
		DNSPublicKeyMatchesSPKI(AlgorithmMLDSA44, public, other.DNSPublicKeyBytes()) {
		t.Fatal("DNSPublicKeyMatchesSPKI(mldsa44) is not exact")
	}
	if _, err := GenerateKeyPair(AlgorithmMLDSA44, 0, fixedByteReader(0)); err == nil {
		t.Fatal("zero-seed generation accepted")
	}
	if _, err := GenerateKeyPair(AlgorithmMLDSA44, 0, &countingReader{}); err == nil {
		t.Fatal("generation without randomness accepted")
	}
}

// TestAlgorithmVocabularyAddsMLDSA44 pins mldsa44 as a generatable algorithm
// ordered after Ed25519 and before the retired composite, with its exact DNS
// key-record vocabulary and the three-credential profile bound.
func TestAlgorithmVocabularyAddsMLDSA44(t *testing.T) {
	if !AlgorithmMLDSA44.Known() || AlgorithmMLDSA44.Retired() || !AlgorithmMLDSA44.Generatable() {
		t.Fatal("mldsa44 is not a generatable algorithm")
	}
	if parsed, err := ParseAlgorithm("mldsa44"); err != nil || parsed != AlgorithmMLDSA44 {
		t.Fatal("mldsa44 does not parse")
	}
	shuffled := []Algorithm{AlgorithmMLDSA44Ed25519SHA512, AlgorithmMLDSA44, AlgorithmRSASHA256, AlgorithmEd25519SHA256}
	slices.SortFunc(shuffled, CompareAlgorithms)
	if !slices.Equal(shuffled, append(slices.Clone(allAlgorithms), AlgorithmMLDSA44Ed25519SHA512)) {
		t.Fatalf("CompareAlgorithms order = %v", shuffled)
	}
	if set, err := canonicalAlgorithmSet([]Algorithm{AlgorithmMLDSA44, AlgorithmEd25519SHA256, AlgorithmRSASHA256}); err != nil ||
		!slices.Equal(set, allAlgorithms) {
		t.Fatalf("canonicalAlgorithmSet(all) = %v, %v", set, err)
	}
	for _, requested := range [][]Algorithm{
		append(slices.Clone(allAlgorithms), AlgorithmMLDSA44Ed25519SHA512),
		{AlgorithmMLDSA44, AlgorithmMLDSA44Ed25519SHA512},
		{AlgorithmMLDSA44, AlgorithmMLDSA44},
	} {
		if _, err := canonicalAlgorithmSet(requested); err == nil {
			t.Fatalf("requested set %v accepted", requested)
		}
	}
	if got, ok := AlgorithmForDNSKeyType("mldsa44", true); !ok || got != AlgorithmMLDSA44 {
		t.Fatalf("AlgorithmForDNSKeyType(mldsa44) = %q", got)
	}
	for _, token := range []string{"MLDSA44", "ml-dsa-44", "mldsa65"} {
		if _, ok := AlgorithmForDNSKeyType(token, true); ok {
			t.Fatalf("key type %q accepted", token)
		}
	}
	if !AlgorithmMLDSA44.DNSHashAllowed("", false) || AlgorithmMLDSA44.DNSHashAllowed("sha256", true) {
		t.Fatal("mldsa44 records must omit h=")
	}
	raw := bytes.Repeat([]byte{1}, MLDSA44PublicKeyBytes)
	record, err := DNSKeyRecord(AlgorithmMLDSA44, raw)
	if err != nil || record != "v=DKIM1; k=mldsa44; p="+base64.StdEncoding.EncodeToString(raw) || strings.Contains(record, "h=") {
		t.Fatalf("mldsa44 record = %q, %v", record, err)
	}
	if MaxCredentialsPerProfile != 4 {
		t.Fatalf("MaxCredentialsPerProfile = %d", MaxCredentialsPerProfile)
	}
}

// TestGenerationAcceptsAllThreeGeneratableCredentials proves a profile may hold
// distinct RSA, Ed25519, and ML-DSA-44 credentials and that the generation
// model rejects a retired composite alongside pure ML-DSA-44.
func TestGenerationAcceptsAllThreeGeneratableCredentials(t *testing.T) {
	generation := activeBindingGeneration(t, 7, allAlgorithms...)
	defer func() { _ = generation.Close() }()
	credentials := credentialsForModelProfile(generation, "profile-one")
	if algorithms := credentialAlgorithms(credentials); !slices.Equal(algorithms, allAlgorithms) {
		t.Fatalf("algorithms = %v", algorithms)
	}
	selectors := map[string]struct{}{}
	for _, credential := range credentials {
		selectors[credential.Selector()] = struct{}{}
	}
	if len(selectors) != 3 {
		t.Fatal("credentials share a selector")
	}
	builder, err := NewBuilder(8, DatasetStateCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = builder.Close() }()
	profile, err := NewProfile(8, "profile-four", "four.example", RecordStatusActive,
		time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var four []Credential
	var materials []*KeyMaterial
	defer func() { closeKeyMaterials(materials) }()
	for index, algorithm := range append(slices.Clone(allAlgorithms), AlgorithmMLDSA44Ed25519SHA512) {
		pair, pairErr := fixtureKeyPair(t, algorithm)
		if pairErr != nil {
			t.Fatal(pairErr)
		}
		handle := "handle-four-" + strconv.Itoa(index)
		credential, credentialErr := NewCredential(8, profile.ID(), "selector-four-"+strconv.Itoa(index), algorithm, pair.PublicSPKIDER(), handle)
		material, materialErr := NewKeyMaterial(8, "tenant", "four.example", ProfileUseOriginator, handle, pair)
		_ = pair.Close()
		if credentialErr != nil || materialErr != nil {
			t.Fatal(errors.Join(credentialErr, materialErr))
		}
		four = append(four, credential)
		materials = append(materials, material)
	}
	policy, err := NewPolicy(8, "tenant", "four.example", ProfileUseOriginator, profile.ID(), RecordStatusActive, RolloutEnforce, CompatibilityStrict, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.AddProfileWithKeys(profile, four, policy, materials); err == nil {
		if built, buildErr := builder.Build(); buildErr == nil {
			_ = built.Close()
			t.Fatal("profile mixing retired composite and ML-DSA-44 accepted")
		}
	}
}

// TestPlanGlobalAlgorithmSetAddsMLDSA44Everywhere is the extension-campaign
// reproducer: every active binding gains a fresh mldsa44 credential beside
// fresh RSA and Ed25519 keys in one successor, and a rerun is idle.
func TestPlanGlobalAlgorithmSetAddsMLDSA44Everywhere(t *testing.T) {
	source := activeRotationGeneration(t)
	defer func() { _ = source.Close() }()
	candidate, bindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, allAlgorithms))
	if err != nil || candidate == nil || len(bindings) != 2 {
		t.Fatalf("PlanGlobalAlgorithmSet(all) bindings=%d error=%v", len(bindings), err)
	}
	defer func() { _ = candidate.Close() }()
	if len(candidate.Credentials()) != 6 || len(candidate.Handles()) != 6 || len(candidate.KeyMaterials()) != 6 {
		t.Fatalf("candidate credentials=%d handles=%d", len(candidate.Credentials()), len(candidate.Handles()))
	}
	selectors := map[string]struct{}{}
	for _, profileID := range []string{"profile-one", "profile-two"} {
		credentials := credentialsForModelProfile(candidate, profileID)
		if algorithms := credentialAlgorithms(credentials); !slices.Equal(algorithms, allAlgorithms) {
			t.Fatalf("%s algorithms = %v", profileID, algorithms)
		}
		for _, credential := range credentials {
			if !strings.HasPrefix(credential.Selector(), "dkim2-") {
				t.Fatalf("selector %q does not follow the opaque DKIM2 scheme", credential.Selector())
			}
			selectors[credential.Selector()] = struct{}{}
			for _, old := range source.Credentials() {
				if credential.Selector() == old.Selector() || credential.HandleID() == old.HandleID() {
					t.Fatal("candidate reused a source selector or handle")
				}
			}
		}
	}
	if len(selectors) != 6 {
		t.Fatal("candidate selectors are not unique across algorithms")
	}
	for _, material := range candidate.KeyMaterials() {
		if material.Algorithm() == AlgorithmMLDSA44 &&
			!bytes.HasPrefix(material.PrivatePKCS8DER(), mldsa44PKCS8SeedPrefix) {
			t.Fatal("mldsa44 key material is not seed-only PKCS#8")
		}
	}
	if err := ValidateAlgorithmSetCandidate(source, candidate, allAlgorithms, 10); err != nil {
		t.Fatalf("ValidateAlgorithmSetCandidate(all) error = %v", err)
	}
	if err := ValidateAlgorithmSetCandidate(source, candidate, bothAlgorithms, 10); err == nil {
		t.Fatal("all candidate accepted for --keytype both")
	}
	committed := rebasedGeneration(t, candidate, candidate.Number(), DatasetStateCommitted)
	defer func() { _ = committed.Close() }()
	rerun, rerunBindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(committed, allAlgorithms))
	if err != nil || rerun != nil || rerunBindings != nil {
		t.Fatalf("rerun after extension candidate=%v err=%v", rerun != nil, err)
	}
}

// TestPlanGlobalAlgorithmSetReplacesRetiredCompositeWithMLDSA44 proves one
// --keytype all campaign moves a composite-carrying generation to fresh RSA,
// Ed25519, and pure ML-DSA-44 keys and never keeps the composite.
func TestPlanGlobalAlgorithmSetReplacesRetiredCompositeWithMLDSA44(t *testing.T) {
	source := retiredCompositeGeneration(t)
	defer func() { _ = source.Close() }()
	candidate, bindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, allAlgorithms))
	if err != nil || candidate == nil || len(bindings) != 3 {
		t.Fatalf("PlanGlobalAlgorithmSet(all) bindings=%d error=%v", len(bindings), err)
	}
	defer func() { _ = candidate.Close() }()
	if len(candidate.Credentials()) != 9 {
		t.Fatalf("candidate credentials = %d", len(candidate.Credentials()))
	}
	for _, credential := range candidate.Credentials() {
		if credential.Algorithm().Retired() {
			t.Fatal("candidate kept the retired composite")
		}
	}
	if err := ValidateAlgorithmSetCandidate(source, candidate, allAlgorithms, 10); err != nil {
		t.Fatalf("ValidateAlgorithmSetCandidate(all) error = %v", err)
	}
}

// TestPlanGlobalAlgorithmSetNeverDropsMLDSA44 proves a campaign that would
// drop an existing mldsa44 credential is rejected before randomness.
func TestPlanGlobalAlgorithmSetNeverDropsMLDSA44(t *testing.T) {
	source := activeBindingGeneration(t, 7, allAlgorithms...)
	defer func() { _ = source.Close() }()
	for _, requested := range [][]Algorithm{
		bothAlgorithms, {AlgorithmMLDSA44}, {AlgorithmEd25519SHA256, AlgorithmMLDSA44},
	} {
		plan := algorithmSetPlanForTest(source, requested)
		random := &failingReader{}
		plan.Random = random
		candidate, bindings, err := PlanGlobalAlgorithmSet(plan)
		if err == nil || candidate != nil || bindings != nil || random.reads != 0 {
			t.Fatalf("algorithm set %v accepted or read randomness (%d)", requested, random.reads)
		}
	}
	idle, idleBindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, allAlgorithms))
	if err != nil || idle != nil || idleBindings != nil {
		t.Fatalf("converged all campaign candidate=%v err=%v", idle != nil, err)
	}
}

// TestPlanRotationRotatesAndExtendsMLDSA44 proves the per-binding rotation
// keeps an all-algorithm set, may add mldsa44 to an existing set, classifies
// as a valid lifecycle rotation, and never drops mldsa44.
func TestPlanRotationRotatesAndExtendsMLDSA44(t *testing.T) {
	dual := activeBindingGeneration(t, 7, bothAlgorithms...)
	defer func() { _ = dual.Close() }()
	extended, err := planRotationForTest(t, dual, allAlgorithms)
	if err != nil {
		t.Fatalf("PlanRotation(all) error = %v", err)
	}
	defer func() { _ = extended.Close() }()
	committed := rebasedGeneration(t, extended, extended.Number(), DatasetStateCommitted)
	defer func() { _ = committed.Close() }()
	_, retiring, active, err := uniqueRotatedBinding(committed, dual)
	if err != nil || len(retiring) != 2 || len(active) != 3 {
		t.Fatalf("uniqueRotatedBinding() retiring=%d active=%d error=%v", len(retiring), len(active), err)
	}
	if _, _, _, err := uniqueRotatedBinding(dual, committed); err == nil {
		t.Fatal("classification accepted a successor that drops ML-DSA-44")
	}

	full := activeBindingGeneration(t, 7, allAlgorithms...)
	defer func() { _ = full.Close() }()
	kept, err := planRotationForTest(t, full, nil)
	if err != nil {
		t.Fatalf("PlanRotation(keep all) error = %v", err)
	}
	defer func() { _ = kept.Close() }()
	if algorithms := credentialAlgorithms(credentialsForModelProfile(kept, "profile-one")); !slices.Equal(algorithms, allAlgorithms) {
		t.Fatalf("kept algorithms = %v", algorithms)
	}
	if candidate, err := planRotationForTest(t, full, bothAlgorithms); err == nil || candidate != nil {
		t.Fatal("rotation dropped ML-DSA-44")
	}
}

// TestChangedActiveBindingsAcceptsOnlyFreshMLDSA44Extensions pins the
// campaign successor rules for an added mldsa44 credential: it must be fresh,
// bound to the same use, and must not reuse a source selector or handle.
func TestChangedActiveBindingsAcceptsOnlyFreshMLDSA44Extensions(t *testing.T) {
	source := activeBindingGeneration(t, 7, bothAlgorithms...)
	defer func() { _ = source.Close() }()
	freshMLDSA := successorKeySpec{algorithm: AlgorithmMLDSA44, selector: "selector-new-ml", handle: "handle-new-ml"}
	for _, test := range []struct {
		name   string
		specs  []successorKeySpec
		accept bool
	}{
		{name: "complete fresh all extension", accept: true, specs: append(freshDualSpecs(), freshMLDSA)},
		{name: "mldsa44 reuses source selector", specs: append(freshDualSpecs(), successorKeySpec{
			algorithm: AlgorithmMLDSA44, selector: "selector-one-ed", handle: "handle-new-ml"})},
		{name: "mldsa44 reuses source handle", specs: append(freshDualSpecs(), successorKeySpec{
			algorithm: AlgorithmMLDSA44, selector: "selector-new-ml", handle: "handle-one-rsa"})},
		{name: "mldsa44 for another use", specs: append(freshDualSpecs(), successorKeySpec{
			algorithm: AlgorithmMLDSA44, selector: "selector-new-ml", handle: "handle-new-ml", use: ProfileUseDeliveryStatus})},
		{name: "mldsa44 replaces ed25519", specs: []successorKeySpec{freshDualSpecs()[0], freshMLDSA}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, buildErr := buildSuccessorForTest(t, source, test.specs)
			if buildErr != nil {
				if test.accept {
					t.Fatalf("fixture build error = %v", buildErr)
				}
				return
			}
			defer func() { _ = candidate.Close() }()
			changed, err := ChangedActiveBindings(source, candidate, 10)
			if test.accept != (err == nil) {
				t.Fatalf("ChangedActiveBindings() accept=%v error=%v", test.accept, err)
			}
			if test.accept && (len(changed) != 1 || changed[0].Domain() != "one.example") {
				t.Fatalf("changed = %d", len(changed))
			}
		})
	}
}

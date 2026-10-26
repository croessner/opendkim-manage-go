package dkim2model

import (
	"errors"
	"io"
	"slices"
	"testing"
)

// planRotationForTest rotates the one.example binding to the requested set;
// a nil set keeps the binding's current set.
func planRotationForTest(t *testing.T, current *Generation, requested []Algorithm) (*Generation, error) {
	t.Helper()
	return PlanRotation(RotationPlan{
		Current: current, NextGeneration: current.Number() + 1, TenantID: "tenant", Domain: "one.example",
		Use: ProfileUseOriginator, Algorithms: requested, RSABits: DefaultRSABits,
		AllocationAttempts: 16, Random: &sequenceReader{}, History: collisionSet{},
		Generate: func(algorithm Algorithm, bits int, _ io.Reader) (*KeyPair, error) {
			return GenerateKeyPair(algorithm, bits, nil)
		},
	})
}

// TestPlanRotationExtendsAlgorithmSet proves a rotation may still extend a
// binding's set with a generatable algorithm, that lifecycle classification
// retires the old key and activates both new ones, and that a rotation never
// drops a generatable algorithm.
func TestPlanRotationExtendsAlgorithmSet(t *testing.T) {
	current := activeBindingGeneration(t, 7, AlgorithmEd25519SHA256)
	defer func() { _ = current.Close() }()
	both := []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256}
	candidate, err := planRotationForTest(t, current, both)
	if err != nil {
		t.Fatalf("PlanRotation(extension) error = %v", err)
	}
	defer func() { _ = candidate.Close() }()
	if algorithms := credentialAlgorithms(credentialsForModelProfile(candidate, "profile-one")); !slices.Equal(algorithms, both) {
		t.Fatalf("candidate algorithms = %v", algorithms)
	}
	committed := rebasedGeneration(t, candidate, candidate.Number(), DatasetStateCommitted)
	defer func() { _ = committed.Close() }()
	binding, retiring, active, err := uniqueRotatedBinding(committed, current)
	if err != nil || binding.Domain() != "one.example" || len(retiring) != 1 || len(active) != 2 {
		t.Fatalf("uniqueRotatedBinding() retiring=%d active=%d error=%v", len(retiring), len(active), err)
	}
	if _, _, _, err := uniqueRotatedBinding(current, committed); err == nil {
		t.Fatal("classification accepted a successor that drops RSA")
	}
	dual := activeBindingGeneration(t, 7, both...)
	defer func() { _ = dual.Close() }()
	if _, err := planRotationForTest(t, dual, []Algorithm{AlgorithmRSASHA256}); err == nil {
		t.Fatal("rotation dropped Ed25519")
	}
}

// TestPlanRotationReplacesRetiredCompositeOnlyOnRequest proves the
// transitional per-binding path: a binding holding a stored composite cannot
// keep its set, an explicit RSA/Ed25519 request replaces every key and drops
// exactly the composite, and the retired algorithm cannot be requested.
func TestPlanRotationReplacesRetiredCompositeOnlyOnRequest(t *testing.T) {
	current := activeBindingGeneration(t, 7, AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512)
	defer func() { _ = current.Close() }()
	if candidate, err := planRotationForTest(t, current, nil); !errors.Is(err, ErrRetiredAlgorithm) || candidate != nil {
		t.Fatalf("set-preserving rotation of a composite binding error = %v", err)
	}
	for _, requested := range [][]Algorithm{
		{AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512},
		{AlgorithmEd25519SHA256},
		{AlgorithmRSASHA256},
	} {
		if candidate, err := planRotationForTest(t, current, requested); err == nil || candidate != nil {
			t.Fatalf("rotation to %v accepted", requested)
		}
	}
	both := []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256}
	candidate, err := planRotationForTest(t, current, both)
	if err != nil {
		t.Fatalf("PlanRotation(both) error = %v", err)
	}
	defer func() { _ = candidate.Close() }()
	credentials := credentialsForModelProfile(candidate, "profile-one")
	if algorithms := credentialAlgorithms(credentials); !slices.Equal(algorithms, both) {
		t.Fatalf("candidate algorithms = %v", algorithms)
	}
	for _, credential := range credentials {
		for _, old := range credentialsForModelProfile(current, "profile-one") {
			if credential.Selector() == old.Selector() || credential.HandleID() == old.HandleID() {
				t.Fatal("rotation reused a predecessor selector or handle")
			}
		}
	}
	committed := rebasedGeneration(t, candidate, candidate.Number(), DatasetStateCommitted)
	defer func() { _ = committed.Close() }()
	_, retiring, active, err := uniqueRotatedBinding(committed, current)
	if err != nil || len(retiring) != 3 || len(active) != 2 {
		t.Fatalf("uniqueRotatedBinding() retiring=%d active=%d error=%v", len(retiring), len(active), err)
	}
	if retiring[2].Algorithm() != AlgorithmMLDSA44Ed25519SHA512 {
		t.Fatal("retiring set does not carry the composite record for value-aware retirement")
	}
}

// successorKeySpec describes one credential of a hand-built successor; reuse
// keeps the predecessor key of the same algorithm.
type successorKeySpec struct {
	algorithm Algorithm
	selector  string
	handle    string
	use       ProfileUse
	reuse     bool
}

// buildSuccessorForTest constructs one committed successor of the one.example
// binding with exactly the given credential specs, bypassing PlanRotation so
// classification sees deliberately malformed candidates. Fresh composite keys
// are built in the stored encoding to model forged successors.
func buildSuccessorForTest(t *testing.T, predecessor *Generation, specs []successorKeySpec) (*Generation, error) {
	t.Helper()
	number := predecessor.Number() + 1
	builder, err := predecessor.NextBuilder(number, DatasetStateCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = builder.Close() }()
	oldMaterials := map[Algorithm]*KeyMaterial{}
	for _, material := range predecessor.KeyMaterials() {
		oldMaterials[material.Algorithm()] = material
	}
	var credentials []Credential
	var materials []*KeyMaterial
	defer func() { closeKeyMaterials(materials) }()
	for _, spec := range specs {
		use := spec.use
		if use == "" {
			use = ProfileUseOriginator
		}
		var material *KeyMaterial
		if spec.reuse {
			old := oldMaterials[spec.algorithm]
			material, err = NewKeyMaterialDER(number, "tenant", "one.example", use, spec.handle, spec.algorithm, old.PublicSPKIDER(), old.PrivatePKCS8DER())
		} else {
			pair, pairErr := fixtureKeyPair(t, spec.algorithm)
			if pairErr != nil {
				t.Fatal(pairErr)
			}
			material, err = NewKeyMaterial(number, "tenant", "one.example", use, spec.handle, pair)
			_ = pair.Close()
		}
		if err != nil {
			return nil, err
		}
		credential, credentialErr := NewCredential(number, "profile-one", spec.selector, spec.algorithm, material.PublicSPKIDER(), spec.handle)
		if credentialErr != nil {
			_ = material.Close()
			return nil, credentialErr
		}
		credentials = append(credentials, credential)
		materials = append(materials, material)
	}
	if err := builder.ReplaceProfileKeys("profile-one", credentials, materials); err != nil {
		return nil, err
	}
	materials = nil
	return builder.Build()
}

// freshDualSpecs returns fresh RSA and Ed25519 successor credentials.
func freshDualSpecs() []successorKeySpec {
	return []successorKeySpec{
		{algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa"},
		{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
	}
}

// retiredSuccessorCases lists successors of an RSA, Ed25519, and composite
// binding; only the complete fresh RSA/Ed25519 replacement is valid.
func retiredSuccessorCases() []struct {
	name   string
	specs  []successorKeySpec
	accept bool
} {
	return []struct {
		name   string
		specs  []successorKeySpec
		accept bool
	}{
		{name: "fresh dual drops composite", accept: true, specs: freshDualSpecs()},
		{name: "fresh composite re-added", specs: append(freshDualSpecs(), successorKeySpec{
			algorithm: AlgorithmMLDSA44Ed25519SHA512, selector: "selector-new-pq", handle: "handle-new-pq"})},
		{name: "kept composite beside fresh keys", specs: append(freshDualSpecs(), successorKeySpec{
			algorithm: AlgorithmMLDSA44Ed25519SHA512, selector: "selector-one-pq", handle: "handle-one-pq", reuse: true})},
		{name: "drops rsa too", specs: freshDualSpecs()[1:]},
		{name: "drops ed25519 too", specs: freshDualSpecs()[:1]},
		{name: "kept rsa key", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-one-rsa", handle: "handle-one-rsa", reuse: true},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
		}},
		{name: "kept rsa and ed25519 keys", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-one-rsa", handle: "handle-one-rsa", reuse: true},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-one-ed", handle: "handle-one-ed", reuse: true},
		}},
		{name: "rsa reuses composite selector", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-one-pq", handle: "handle-new-rsa"},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
		}},
		{name: "ed25519 reuses composite handle", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa"},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-one-pq"},
		}},
	}
}

// TestUniqueRotatedBindingAllowsDroppingOnlyTheRetiredComposite proves single
// binding lifecycle classification drops exactly the retired algorithm with
// fully fresh RSA and Ed25519 replacements and rejects everything else.
func TestUniqueRotatedBindingAllowsDroppingOnlyTheRetiredComposite(t *testing.T) {
	predecessor := activeBindingGeneration(t, 7, AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512)
	defer func() { _ = predecessor.Close() }()
	for _, test := range retiredSuccessorCases() {
		t.Run(test.name, func(t *testing.T) {
			candidate, err := buildSuccessorForTest(t, predecessor, test.specs)
			if err != nil {
				if test.accept {
					t.Fatalf("fixture build error = %v", err)
				}
				return // the generation builder already refuses the shape
			}
			defer func() { _ = candidate.Close() }()
			_, retiring, active, err := uniqueRotatedBinding(candidate, predecessor)
			if test.accept != (err == nil) {
				t.Fatalf("uniqueRotatedBinding() accept=%v error=%v", test.accept, err)
			}
			if test.accept && (len(retiring) != 3 || len(active) != 2) {
				t.Fatalf("retiring=%d active=%d", len(retiring), len(active))
			}
		})
	}
}

// TestUniqueRotatedBindingRejectsMalformedExtensions pins the invariants the
// extension relaxation rests on: an unchanged profile cannot gain an
// algorithm, a retired algorithm can never be added, and an added credential
// needs a fresh handle and selector and key material of the replaced binding.
func TestUniqueRotatedBindingRejectsMalformedExtensions(t *testing.T) {
	predecessor := activeBindingGeneration(t, 7, AlgorithmEd25519SHA256)
	defer func() { _ = predecessor.Close() }()
	fresh := func(added successorKeySpec) []successorKeySpec {
		return []successorKeySpec{
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
			added,
		}
	}
	valid, err := buildSuccessorForTest(t, predecessor, fresh(successorKeySpec{
		algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := uniqueRotatedBinding(valid, predecessor); err != nil {
		t.Fatalf("valid extension rejected: %v", err)
	}
	_ = valid.Close()
	for _, test := range []struct {
		name  string
		specs []successorKeySpec
	}{
		{name: "unchanged key gains rsa", specs: []successorKeySpec{
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-one-ed", handle: "handle-one-ed", reuse: true},
			{algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa"},
		}},
		{name: "added retired composite", specs: fresh(successorKeySpec{
			algorithm: AlgorithmMLDSA44Ed25519SHA512, selector: "selector-new-pq", handle: "handle-new-pq"})},
		{name: "added credential reuses old handle", specs: fresh(successorKeySpec{
			algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-one-ed"})},
		{name: "added credential reuses old selector", specs: fresh(successorKeySpec{
			algorithm: AlgorithmRSASHA256, selector: "selector-one-ed", handle: "handle-new-rsa"})},
		{name: "added material for another use", specs: fresh(successorKeySpec{
			algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa",
			use: ProfileUseOrdinaryTransit})},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, err := buildSuccessorForTest(t, predecessor, test.specs)
			if err != nil {
				return // the generation builder already refuses the shape
			}
			defer func() { _ = candidate.Close() }()
			if _, _, _, err := uniqueRotatedBinding(candidate, predecessor); err == nil {
				t.Fatal("malformed extension classified as a valid rotation")
			}
		})
	}
}

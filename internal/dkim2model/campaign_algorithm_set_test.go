package dkim2model

import (
	"errors"
	"io"
	"slices"
	"testing"
	"time"
)

// bothAlgorithms is the RSA plus Ed25519 set requested by --keytype both.
var bothAlgorithms = []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256}

// storedAlgorithms is the RSA, Ed25519, and retired composite set an earlier
// extension campaign stored for every binding.
var storedAlgorithms = []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512}

// algorithmSetPlanForTest returns a deterministic global algorithm-set plan for current.
func algorithmSetPlanForTest(current *Generation, requested []Algorithm) GlobalAlgorithmSetPlan {
	return GlobalAlgorithmSetPlan{
		Current: current, NextGeneration: current.Number() + 1, Algorithms: requested,
		Identifiers: collisionSet{}, Random: &sequenceReader{},
		Limits: campaignLimitsForTest(),
		Generate: func(algorithm Algorithm, bits int, _ io.Reader) (*KeyPair, error) {
			return GenerateKeyPair(algorithm, bits, nil)
		},
	}
}

// campaignLimitsForTest returns the bounded limits shared by campaign tests.
func campaignLimitsForTest() RotationLimits {
	return RotationLimits{RotateAfter: 30 * 24 * time.Hour, MaximumClockSkew: 5 * time.Minute,
		AllocationAttempts: 16, RSABits: DefaultRSABits, MaximumBindings: 10}
}

// bindingSpecForTest describes one active binding of a hand-built generation.
type bindingSpecForTest struct {
	domain     string
	suffix     string
	use        ProfileUse
	algorithms []Algorithm
}

// bindingsGenerationForTest builds one committed generation with the given
// active bindings; composite keys use the stored encoding.
func bindingsGenerationForTest(t *testing.T, number uint64, specs []bindingSpecForTest) *Generation {
	t.Helper()
	builder, err := NewBuilder(number, DatasetStateCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = builder.Close() }()
	for _, spec := range specs {
		profile, err := NewProfile(number, "profile-"+spec.suffix, spec.domain, RecordStatusActive,
			time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		var credentials []Credential
		var materials []*KeyMaterial
		for _, algorithm := range spec.algorithms {
			pair, pairErr := fixtureKeyPair(t, algorithm)
			if pairErr != nil {
				t.Fatal(pairErr)
			}
			handle := "handle-" + spec.suffix + "-" + string(algorithm)[:3]
			credential, credentialErr := NewCredential(number, profile.ID(), "selector-"+spec.suffix+"-"+string(algorithm)[:3],
				algorithm, pair.PublicSPKIDER(), handle)
			material, materialErr := NewKeyMaterial(number, "tenant", spec.domain, spec.use, handle, pair)
			_ = pair.Close()
			if credentialErr != nil || materialErr != nil {
				closeKeyMaterials(materials)
				t.Fatal(errors.Join(credentialErr, materialErr))
			}
			credentials = append(credentials, credential)
			materials = append(materials, material)
		}
		policy, err := NewPolicy(number, "tenant", spec.domain, spec.use, profile.ID(), RecordStatusActive, RolloutEnforce, CompatibilityStrict, "")
		if err == nil {
			err = builder.AddProfileWithKeys(profile, credentials, policy, materials)
		}
		closeKeyMaterials(materials)
		if err != nil {
			t.Fatal(err)
		}
	}
	generation, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	return generation
}

// retiredCompositeGeneration models the current generation after the
// earlier composite extension campaign: every native use carries RSA,
// Ed25519, and the retired composite.
func retiredCompositeGeneration(t *testing.T) *Generation {
	t.Helper()
	return bindingsGenerationForTest(t, 68, []bindingSpecForTest{
		{domain: "one.example", suffix: "origin", use: ProfileUseOriginator, algorithms: storedAlgorithms},
		{domain: "one.example", suffix: "dsn", use: ProfileUseDeliveryStatus, algorithms: storedAlgorithms},
		{domain: "transit.example", suffix: "transit", use: ProfileUseOrdinaryTransit, algorithms: storedAlgorithms},
	})
}

// failingReader fails every read, proving that a plan stops before randomness.
type failingReader struct{ reads int }

// Read records the attempt and fails.
func (r *failingReader) Read([]byte) (int, error) {
	r.reads++
	return 0, errors.New("randomness must not be consumed")
}

// TestPlanGlobalAlgorithmSetExtendsEveryBinding proves the campaign mechanism
// still extends every active binding with fresh keys of the requested set.
func TestPlanGlobalAlgorithmSetExtendsEveryBinding(t *testing.T) {
	source := activeRotationGeneration(t)
	defer func() { _ = source.Close() }()
	candidate, bindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, bothAlgorithms))
	if err != nil || candidate == nil {
		t.Fatalf("PlanGlobalAlgorithmSet() error = %v", err)
	}
	defer func() { _ = candidate.Close() }()
	if len(bindings) != 2 || bindings[0].Domain() != "one.example" || bindings[1].Domain() != "two.example" {
		t.Fatalf("bindings = %d", len(bindings))
	}
	for _, profileID := range []string{"profile-one", "profile-two"} {
		if algorithms := credentialAlgorithms(credentialsForModelProfile(candidate, profileID)); !slices.Equal(algorithms, bothAlgorithms) {
			t.Fatalf("%s algorithms = %v", profileID, algorithms)
		}
	}
	changed, err := ChangedActiveBindings(source, candidate, 10)
	if err != nil || len(changed) != 2 {
		t.Fatalf("ChangedActiveBindings() = %d, %v", len(changed), err)
	}
	if err := ValidateAlgorithmSetCandidate(source, candidate, bothAlgorithms, 10); err != nil {
		t.Fatalf("ValidateAlgorithmSetCandidate(both) error = %v", err)
	}
}

// TestPlanGlobalAlgorithmSetReplacesRetiredCompositeEverywhere is the
// removal-campaign reproducer: a current generation whose every binding holds
// RSA, Ed25519, and the retired composite is rebuilt in one successor with
// fresh RSA and Ed25519 keys only, and the successor validates.
func TestPlanGlobalAlgorithmSetReplacesRetiredCompositeEverywhere(t *testing.T) {
	source := retiredCompositeGeneration(t)
	defer func() { _ = source.Close() }()
	candidate, bindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, bothAlgorithms))
	if err != nil || candidate == nil || len(bindings) != 3 {
		t.Fatalf("PlanGlobalAlgorithmSet(both) bindings=%d error=%v", len(bindings), err)
	}
	defer func() { _ = candidate.Close() }()
	if len(candidate.Credentials()) != 6 || len(candidate.Handles()) != 6 {
		t.Fatalf("candidate credentials=%d handles=%d", len(candidate.Credentials()), len(candidate.Handles()))
	}
	for _, credential := range candidate.Credentials() {
		if !credential.Algorithm().Generatable() {
			t.Fatal("candidate kept or generated a retired credential")
		}
		for _, old := range source.Credentials() {
			if credential.Selector() == old.Selector() || credential.HandleID() == old.HandleID() {
				t.Fatal("candidate reused a source selector or handle")
			}
		}
	}
	changed, err := ChangedActiveBindings(source, candidate, 10)
	if err != nil || len(changed) != 3 {
		t.Fatalf("ChangedActiveBindings() = %d, %v", len(changed), err)
	}
	if err := ValidateAlgorithmSetCandidate(source, candidate, bothAlgorithms, 10); err != nil {
		t.Fatalf("ValidateAlgorithmSetCandidate(both) error = %v", err)
	}

	committed := rebasedGeneration(t, candidate, candidate.Number(), DatasetStateCommitted)
	defer func() { _ = committed.Close() }()
	rerun, rerunBindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(committed, bothAlgorithms))
	if err != nil || rerun != nil || rerunBindings != nil {
		t.Fatalf("rerun after removal candidate=%v err=%v", rerun != nil, err)
	}
}

// TestPlanGlobalAlgorithmSetNeverDropsAGeneratableAlgorithm proves that a
// request missing RSA or Ed25519 of any binding, or requesting the retired
// composite, rejects the whole campaign before randomness.
func TestPlanGlobalAlgorithmSetNeverDropsAGeneratableAlgorithm(t *testing.T) {
	retired := retiredCompositeGeneration(t)
	defer func() { _ = retired.Close() }()
	dual := activeRotationGeneration(t)
	defer func() { _ = dual.Close() }()
	for _, test := range []struct {
		source    *Generation
		requested []Algorithm
	}{
		{retired, []Algorithm{AlgorithmEd25519SHA256}},
		{retired, []Algorithm{AlgorithmRSASHA256}},
		{retired, storedAlgorithms},
		{retired, []Algorithm{AlgorithmMLDSA44Ed25519SHA512}},
		{dual, []Algorithm{AlgorithmEd25519SHA256}},
		{dual, []Algorithm{AlgorithmEd25519SHA256, AlgorithmMLDSA44Ed25519SHA512}},
		{dual, nil},
		{dual, []Algorithm{AlgorithmEd25519SHA256, AlgorithmEd25519SHA256, AlgorithmRSASHA256}},
		{dual, []Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256, Algorithm("unknown")}},
	} {
		plan := algorithmSetPlanForTest(test.source, test.requested)
		random := &failingReader{}
		plan.Random = random
		candidate, bindings, err := PlanGlobalAlgorithmSet(plan)
		if err == nil || candidate != nil || bindings != nil || random.reads != 0 {
			if candidate != nil {
				_ = candidate.Close()
			}
			t.Fatalf("algorithm set %v accepted or read randomness (%d)", test.requested, random.reads)
		}
	}
}

// TestPlanGlobalAlgorithmSetIsIdleWhenEveryBindingHasTheRequestedSet proves an
// already converged dataset is not rotated again by a repeated campaign.
func TestPlanGlobalAlgorithmSetIsIdleWhenEveryBindingHasTheRequestedSet(t *testing.T) {
	source := activeBindingGeneration(t, 7, bothAlgorithms...)
	defer func() { _ = source.Close() }()
	candidate, bindings, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, bothAlgorithms))
	if err != nil || candidate != nil || bindings != nil {
		t.Fatalf("idle campaign candidate=%v bindings=%d err=%v", candidate != nil, len(bindings), err)
	}
}

// TestChangedActiveBindingsDropsOnlyTheRetiredComposite pins the campaign
// successor rules for a composite-carrying source: every credential is fresh,
// RSA and Ed25519 survive, the composite is dropped and never regenerated.
func TestChangedActiveBindingsDropsOnlyTheRetiredComposite(t *testing.T) {
	source := activeBindingGeneration(t, 7, storedAlgorithms...)
	defer func() { _ = source.Close() }()
	for _, test := range retiredSuccessorCases() {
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

// TestChangedActiveBindingsAcceptsOnlyCompleteExtensions pins the extension
// rules: every credential is fresh, every source algorithm survives, and no
// selector or handle is reused.
func TestChangedActiveBindingsAcceptsOnlyCompleteExtensions(t *testing.T) {
	source := activeBindingGeneration(t, 7, AlgorithmEd25519SHA256)
	defer func() { _ = source.Close() }()
	for _, test := range []struct {
		name   string
		specs  []successorKeySpec
		accept bool
	}{
		{name: "complete fresh extension", accept: true, specs: freshDualSpecs()},
		{name: "retained source credential", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa"},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-one-ed", handle: "handle-one-ed", reuse: true},
		}},
		{name: "dropped algorithm", specs: freshDualSpecs()[:1]},
		{name: "added retired composite", specs: append(freshDualSpecs(), successorKeySpec{
			algorithm: AlgorithmMLDSA44Ed25519SHA512, selector: "selector-new-pq", handle: "handle-new-pq"})},
		{name: "added credential reuses source selector", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-one-ed", handle: "handle-new-rsa"},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
		}},
		{name: "added credential reuses source handle", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-one-ed"},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
		}},
		{name: "added credential for another use", specs: []successorKeySpec{
			{algorithm: AlgorithmRSASHA256, selector: "selector-new-rsa", handle: "handle-new-rsa", use: ProfileUseDeliveryStatus},
			{algorithm: AlgorithmEd25519SHA256, selector: "selector-new-ed", handle: "handle-new-ed"},
		}},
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

// TestValidateAlgorithmSetCandidateRequiresEveryBindingAndTheExactSet proves
// the resume check binds a stored candidate to the requested set.
func TestValidateAlgorithmSetCandidateRequiresEveryBindingAndTheExactSet(t *testing.T) {
	source := retiredCompositeGeneration(t)
	defer func() { _ = source.Close() }()
	candidate, _, err := PlanGlobalAlgorithmSet(algorithmSetPlanForTest(source, bothAlgorithms))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = candidate.Close() }()
	for _, requested := range [][]Algorithm{storedAlgorithms, {AlgorithmEd25519SHA256}, {AlgorithmRSASHA256}} {
		if err := ValidateAlgorithmSetCandidate(source, candidate, requested, 10); err == nil {
			t.Fatalf("stored candidate accepted for requested set %v", requested)
		}
	}
	partial, err := PlanRotation(RotationPlan{
		Current: source, NextGeneration: source.Number() + 1, TenantID: "tenant", Domain: "one.example", Use: ProfileUseOriginator,
		Algorithms: bothAlgorithms, RSABits: DefaultRSABits, AllocationAttempts: 16,
		Random: &sequenceReader{}, History: collisionSet{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = partial.Close() }()
	if err := ValidateAlgorithmSetCandidate(source, partial, bothAlgorithms, 10); err == nil {
		t.Fatal("stored candidate leaving an active binding unrotated accepted")
	}
}

// TestPlanGlobalRotationKeepsUndueCompositeAndRefusesDueComposite pins the
// daily campaign on a composite-carrying current generation: an undue
// composite binding stays unchanged beside a rotated due binding, while a due
// composite binding fails closed before randomness instead of dropping or
// regenerating the retired algorithm.
func TestPlanGlobalRotationKeepsUndueCompositeAndRefusesDueComposite(t *testing.T) {
	current := bindingsGenerationForTest(t, 9, []bindingSpecForTest{
		{domain: "one.example", suffix: "origin", use: ProfileUseOriginator, algorithms: bothAlgorithms},
		{domain: "two.example", suffix: "other", use: ProfileUseOriginator, algorithms: storedAlgorithms},
	})
	defer func() { _ = current.Close() }()
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	history := lineageHistoryForGenerations(t, current)
	for index := range history.Facts {
		if history.Facts[index].domain == "two.example" {
			history.Facts[index].created = "20260801000000Z"
		}
	}
	plan := GlobalRotationPlan{
		Current: current, NextGeneration: current.Number() + 1, Now: now, History: history,
		Identifiers: collisionSet{}, Random: &sequenceReader{}, Limits: campaignLimitsForTest(),
	}
	candidate, decisions, err := PlanGlobalRotation(plan)
	if err != nil || candidate == nil || len(decisions) != 1 {
		t.Fatalf("PlanGlobalRotation(undue composite) decisions=%d err=%v", len(decisions), err)
	}
	defer func() { _ = candidate.Close() }()
	if algorithms := credentialAlgorithms(credentialsForModelProfile(candidate, "profile-other")); !slices.Equal(algorithms, storedAlgorithms) {
		t.Fatalf("undue composite binding algorithms = %v", algorithms)
	}
	changed, err := ChangedActiveBindings(current, candidate, 10)
	if err != nil || len(changed) != 1 || changed[0].Domain() != "one.example" {
		t.Fatalf("ChangedActiveBindings() = %d, %v", len(changed), err)
	}

	plan.History = lineageHistoryForGenerations(t, current)
	random := &failingReader{}
	plan.Random = random
	blocked, blockedDecisions, err := PlanGlobalRotation(plan)
	if !errors.Is(err, ErrRetiredAlgorithm) || blocked != nil || blockedDecisions != nil || random.reads != 0 {
		t.Fatalf("PlanGlobalRotation(due composite) err=%v reads=%d", err, random.reads)
	}
}

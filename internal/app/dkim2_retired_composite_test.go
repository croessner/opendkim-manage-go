package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/opendkim-manage-go/internal/cli"
	"github.com/croessner/opendkim-manage-go/internal/config"
	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
	"github.com/croessner/opendkim-manage-go/internal/dkim2store"
	"github.com/croessner/opendkim-manage-go/internal/dnsupdate"
)

// bothAlgorithms is the RSA plus Ed25519 set requested by --keytype both.
var bothAlgorithms = []dkim2model.Algorithm{dkim2model.AlgorithmRSASHA256, dkim2model.AlgorithmEd25519SHA256}

// storedCompositeAlgorithms is the set an earlier composite extension
// campaign stored for every binding.
var storedCompositeAlgorithms = []dkim2model.Algorithm{
	dkim2model.AlgorithmRSASHA256, dkim2model.AlgorithmEd25519SHA256, dkim2model.AlgorithmMLDSA44Ed25519SHA512,
}

// Stored id-MLDSA44-Ed25519-SHA512 DER prefixes, duplicated here so the
// fixture independently pins the encoding the transitional parser accepts.
var (
	storedCompositePKCS8Prefix = []byte{
		0x30, 0x51, 0x02, 0x01, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06,
		0x27, 0x04, 0x40,
	}
	storedCompositeSPKIPrefix = []byte{
		0x30, 0x82, 0x05, 0x51, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27,
		0x03, 0x82, 0x05, 0x41, 0x00,
	}
)

// fixtureKeyPair returns a fresh key of any recognized algorithm; the retired
// composite is built in its stored LDAP encoding because it can no longer be
// generated.
func fixtureKeyPair(t *testing.T, algorithm dkim2model.Algorithm) (*dkim2model.KeyPair, error) {
	t.Helper()
	if !algorithm.Retired() {
		return dkim2model.GenerateKeyPair(algorithm, 3072, nil)
	}
	seeds := make([]byte, 64)
	if _, err := rand.Read(seeds); err != nil {
		return nil, err
	}
	mlKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seeds[:32])
	if err != nil {
		return nil, err
	}
	edPrivate := ed25519.NewKeyFromSeed(seeds[32:])
	public := append(mlKey.PublicKey().Bytes(), edPrivate.Public().(ed25519.PublicKey)...)
	return dkim2model.NewKeyPair(algorithm,
		append(bytes.Clone(storedCompositePKCS8Prefix), seeds...), append(bytes.Clone(storedCompositeSPKIPrefix), public...))
}

// retiredCompositeCampaignGeneration models production after the composite
// extension campaign: every native use carries RSA, Ed25519, and composite.
func retiredCompositeCampaignGeneration(t *testing.T) *dkim2model.Generation {
	t.Helper()
	return rotationGenerationBindings(t, []rotationBindingSpec{
		{domain: "one.example", suffix: "origin", algorithms: storedCompositeAlgorithms},
		{domain: "one.example", suffix: "dsn", use: dkim2model.ProfileUseDeliveryStatus, algorithms: storedCompositeAlgorithms},
		{domain: "transit.example", suffix: "transit", use: dkim2model.ProfileUseOrdinaryTransit, algorithms: storedCompositeAlgorithms},
	})
}

// recordingRotationPublisher records every published record for content checks.
type recordingRotationPublisher struct {
	inner   *fakeRotationPublisher
	records []dnsupdate.ExpectedTXT
}

// ResolveUpdateZone delegates to the fake publisher.
func (p *recordingRotationPublisher) ResolveUpdateZone(ctx context.Context, zone string) (string, error) {
	return p.inner.ResolveUpdateZone(ctx, zone)
}

// PublishIfAbsent records the exact record and delegates to the fake publisher.
func (p *recordingRotationPublisher) PublishIfAbsent(ctx context.Context, zone string, record dnsupdate.ExpectedTXT) (dnsupdate.PublishResult, error) {
	p.records = append(p.records, record)
	return p.inner.PublishIfAbsent(ctx, zone, record)
}

// compositeRecords counts records carrying the retired composite key type.
func compositeRecords(records []dnsupdate.ExpectedTXT) int {
	count := 0
	for _, record := range records {
		if strings.Contains(record.Content, "k=mldsa44-ed25519-sha512") {
			count++
		}
	}
	return count
}

// newRetiredCompositeHarness configures an automatic run over the composite
// current generation with a recording DNS publisher.
func newRetiredCompositeHarness(t *testing.T, opts *cli.Options) (*DKIM2Manager, *fakeRotationRepository, *recordingRotationPublisher, *dkim2model.Generation) {
	t.Helper()
	current := retiredCompositeCampaignGeneration(t)
	manager, repository, _, _ := newExtensionCampaignHarness(t, current, opts)
	publisher := &recordingRotationPublisher{inner: &fakeRotationPublisher{events: repository.events}}
	manager.newRotationPublisher = func(*config.Config) (dkim2RotationPublisher, error) { return publisher, nil }
	return manager, repository, publisher, current
}

// promoteActivatedCandidate makes the activated campaign candidate the
// repository's current generation and retains the old one as predecessor.
func promoteActivatedCandidate(repository *fakeRotationRepository) {
	repository.retained[repository.current.Number()] = repository.current
	repository.current, repository.pending = repository.pending, nil
	repository.observed = repository.current.Number()
	repository.campaignMetadata = nil
}

// TestDKIM2RemovalCampaignReplacesCompositeEverywhere is the production
// migration reproducer: one --auto --keytype both run rebuilds every active
// binding of a composite-carrying current generation with fresh RSA and
// Ed25519 keys only, publishes no composite record, and a rerun is idle.
func TestDKIM2RemovalCampaignReplacesCompositeEverywhere(t *testing.T) {
	opts := &cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072, KeyType: "both"}
	manager, repository, publisher, current := newRetiredCompositeHarness(t, opts)
	defer repository.close()

	result, err := manager.Run()
	if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated {
		t.Fatalf("removal result=%#v err=%v", result, err)
	}
	if repository.stageCalls != 1 || repository.commitCalls != 1 || len(publisher.records) != 6 ||
		compositeRecords(publisher.records) != 0 {
		t.Fatalf("stage=%d commit=%d records=%d composite=%d", repository.stageCalls, repository.commitCalls,
			len(publisher.records), compositeRecords(publisher.records))
	}
	candidate := repository.pending
	if candidate.Number() != current.Number()+1 || len(candidate.Credentials()) != 6 {
		t.Fatalf("candidate generation=%d credentials=%d", candidate.Number(), len(candidate.Credentials()))
	}
	for _, profile := range candidate.Profiles() {
		credentials := credentialsForProfile(candidate, profile.ID())
		algorithms := make([]dkim2model.Algorithm, len(credentials))
		for index, credential := range credentials {
			algorithms[index] = credential.Algorithm()
			if _, reused := current.CredentialByDomainSelector(profile.SigningDomain(), credential.Selector()); reused {
				t.Fatal("removal campaign kept a source selector")
			}
		}
		slices.SortFunc(algorithms, dkim2model.CompareAlgorithms)
		if !slices.Equal(algorithms, bothAlgorithms) {
			t.Fatalf("%s algorithms = %v", profile.ID(), algorithms)
		}
	}

	promoteActivatedCandidate(repository)
	publisher.records = nil
	result, err = manager.Run()
	if err != nil || repository.stageCalls != 1 || repository.commitCalls != 1 || repository.pending != nil ||
		compositeRecords(publisher.records) != 0 ||
		result.DKIM2Outcome != DKIM2OutcomeReconciled && result.DKIM2Outcome != DKIM2OutcomeIdle {
		t.Fatalf("rerun result=%#v stage=%d err=%v", result, repository.stageCalls, err)
	}
}

// TestDKIM2RemovalCampaignDryRunPerformsNoWrites proves the removal campaign
// plans in memory without staging, DNS, TSIG, or retention.
func TestDKIM2RemovalCampaignDryRunPerformsNoWrites(t *testing.T) {
	manager, repository, _, _ := newRetiredCompositeHarness(t,
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072, KeyType: "both", DryRun: true})
	defer repository.close()
	manager.newRotationPublisher = func(*config.Config) (dkim2RotationPublisher, error) {
		t.Fatal("dry-run opened DNS publisher")
		return nil, nil
	}
	manager.newRotationProof = func(*config.Config) (dkim2RotationProof, error) {
		t.Fatal("dry-run opened DNS proof")
		return nil, nil
	}

	result, err := manager.Run()
	if err != nil || result.DKIM2Outcome != DKIM2OutcomeDryRun || repository.stageCalls != 0 ||
		repository.commitCalls != 0 || repository.pending != nil || len(repository.deleteCalls) != 0 {
		t.Fatalf("dry-run result=%#v stage=%d commit=%d deletes=%v err=%v",
			result, repository.stageCalls, repository.commitCalls, repository.deleteCalls, err)
	}
}

// TestDKIM2RemovalCampaignNeverDropsRSAOrEd25519 proves a narrower request
// that would also drop RSA or Ed25519 fails closed before any mutation.
func TestDKIM2RemovalCampaignNeverDropsRSAOrEd25519(t *testing.T) {
	for _, keyType := range []string{"rsa", "ed25519"} {
		t.Run(keyType, func(t *testing.T) {
			manager, repository, publisher, _ := newRetiredCompositeHarness(t,
				&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072, KeyType: keyType})
			defer repository.close()
			random := &forbiddenRandom{}
			manager.random = random
			if _, err := manager.Run(); err == nil || repository.stageCalls != 0 || len(publisher.records) != 0 || random.reads != 0 {
				t.Fatalf("narrowing removal stage=%d records=%d random=%d err=%v",
					repository.stageCalls, len(publisher.records), random.reads, err)
			}
		})
	}
}

// TestDKIM2RemovalCampaignResumesStoredCandidate proves an interrupted
// removal campaign resumes the exact staged candidate without new keys, with
// the same --keytype and through the daily --auto job.
func TestDKIM2RemovalCampaignResumesStoredCandidate(t *testing.T) {
	for _, keyType := range []string{"both", ""} {
		t.Run("keytype="+keyType, func(t *testing.T) {
			manager, repository, publisher, _ := newRetiredCompositeHarness(t,
				&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072, KeyType: "both"})
			defer repository.close()
			publisher.inner.failAt = 3
			if _, err := manager.Run(); err == nil || repository.stageCalls != 1 || repository.commitCalls != 0 {
				t.Fatalf("interrupted removal stage=%d commit=%d err=%v", repository.stageCalls, repository.commitCalls, err)
			}
			manager.opts.KeyType = keyType
			publisher.inner.failAt = 0
			random := &forbiddenRandom{}
			manager.random = random
			result, err := manager.Run()
			if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated || repository.stageCalls != 1 ||
				repository.commitCalls != 1 || random.reads != 0 || compositeRecords(publisher.records) != 0 {
				t.Fatalf("resume result=%#v stage=%d commit=%d random=%d err=%v",
					result, repository.stageCalls, repository.commitCalls, random.reads, err)
			}
		})
	}
}

// TestDKIM2DailyAutoKeepsWorkingOnCompositeCurrentGeneration proves the daily
// --auto without --keytype neither drops nor adds algorithms: with no due
// binding it stays idle and keeps reconciling the exact current records,
// including the still-current composite records.
func TestDKIM2DailyAutoKeepsWorkingOnCompositeCurrentGeneration(t *testing.T) {
	manager, repository, publisher, _ := newRetiredCompositeHarness(t,
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072})
	defer repository.close()

	result, err := manager.Run()
	if err != nil || repository.stageCalls != 0 || repository.pending != nil ||
		result.DKIM2Outcome != DKIM2OutcomeReconciled && result.DKIM2Outcome != DKIM2OutcomeIdle {
		t.Fatalf("daily result=%#v stage=%d err=%v", result, repository.stageCalls, err)
	}
	if len(publisher.records) != 9 || compositeRecords(publisher.records) != 3 {
		t.Fatalf("reconciled records=%d composite=%d", len(publisher.records), compositeRecords(publisher.records))
	}
	for _, record := range publisher.records {
		if strings.Contains(record.Content, "k=mldsa44-ed25519-sha512") && strings.Contains(record.Content, "h=") {
			t.Fatalf("composite expectation carries h=: %q", record.Content)
		}
	}
}

// TestDKIM2DailyAutoRefusesDueCompositeBinding proves a due binding that
// still carries the retired composite blocks the daily campaign with
// operator guidance before randomness, staging, or DNS.
func TestDKIM2DailyAutoRefusesDueCompositeBinding(t *testing.T) {
	manager, repository, publisher, _ := newRetiredCompositeHarness(t,
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072})
	defer repository.close()
	manager.now = func() time.Time { return time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC) }
	random := &forbiddenRandom{}
	manager.random = random

	_, err := manager.Run()
	if err == nil || !strings.Contains(err.Error(), "--keytype both") || repository.stageCalls != 0 ||
		len(publisher.records) != 0 || random.reads != 0 {
		t.Fatalf("due composite stage=%d records=%d random=%d err=%v",
			repository.stageCalls, len(publisher.records), random.reads, err)
	}
}

// TestDKIM2ManualRotationReplacesCompositeOnlyWithKeyTypeBoth proves the
// per-domain path: without --keytype a composite binding fails closed with
// guidance; --keytype both publishes and activates fresh RSA and Ed25519 keys.
func TestDKIM2ManualRotationReplacesCompositeOnlyWithKeyTypeBoth(t *testing.T) {
	for _, keyType := range []string{"", "both"} {
		t.Run("keytype="+keyType, func(t *testing.T) {
			manager, repository, events := newRotationHarness(t, rotationGeneration(t, storedCompositeAlgorithms),
				&cli.Options{Rotate: true, Domains: []string{"example.test"}, UpdateDNS: true, Yes: true, Size: 3072, KeyType: keyType})
			defer repository.close()
			publisher := &recordingRotationPublisher{inner: &fakeRotationPublisher{events: events}}
			manager.newRotationPublisher = func(*config.Config) (dkim2RotationPublisher, error) { return publisher, nil }
			manager.newRotationProof = func(*config.Config) (dkim2RotationProof, error) { return &fakeRotationProof{events: events}, nil }
			result, err := manager.Run()
			if keyType == "" {
				if err == nil || !strings.Contains(err.Error(), "--keytype both") || repository.stageCalls != 0 || len(publisher.records) != 0 {
					t.Fatalf("set-preserving rotation err=%v stage=%d records=%d", err, repository.stageCalls, len(publisher.records))
				}
				return
			}
			if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated || len(publisher.records) != 2 ||
				compositeRecords(publisher.records) != 0 {
				t.Fatalf("result=%#v records=%d err=%v", result, len(publisher.records), err)
			}
		})
	}
}

// rotationRetiredCommittedPair replaces a composite binding with RSA and Ed25519.
func rotationRetiredCommittedPair(t *testing.T) (*dkim2model.Generation, *dkim2model.Generation) {
	t.Helper()
	current := rotationGeneration(t, storedCompositeAlgorithms)
	candidate, err := dkim2model.PlanRotation(dkim2model.RotationPlan{
		Current: current, NextGeneration: current.Number() + 1, TenantID: "tenant-test", Domain: "example.test",
		Use: dkim2model.ProfileUseOriginator, Algorithms: bothAlgorithms, RSABits: 3072,
		AllocationAttempts: 16, Random: rand.Reader, History: publicHistoryForGeneration(current),
	})
	if err != nil {
		_ = current.Close()
		t.Fatal(err)
	}
	committed, err := cloneGenerationWithState(candidate, dkim2model.DatasetStateCommitted)
	_ = candidate.Close()
	if err != nil {
		_ = current.Close()
		t.Fatal(err)
	}
	return current, committed
}

// TestDKIM2ObservationRetiresCompositePredecessorRecords proves the old
// composite record stays an exact predecessor expectation: observation proves
// two active records and all three predecessor records before retirement.
func TestDKIM2ObservationRetiresCompositePredecessorRecords(t *testing.T) {
	predecessor, current := rotationRetiredCommittedPair(t)
	manager, repository, _ := newRotationHarness(t, current, &cli.Options{Observe: true, Domains: []string{"example.test"}})
	defer repository.close()
	repository.retained[predecessor.Number()] = predecessor
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return now }
	repository.activation = dkim2store.CurrentActivation{Generation: current.Number(), ModifiedAt: now.Add(-8 * 24 * time.Hour)}
	exact := dnsupdate.PresenceObservation{Authoritative: dnsupdate.PresenceExact, Recursive: dnsupdate.PresenceExact}
	observer := &fakeDualObserver{observations: []dnsupdate.PresenceObservation{exact, exact, exact, exact, exact}}
	manager.newPresenceObserver = func(*config.Config) (dkim2PresenceObserver, error) { return observer, nil }
	result, err := manager.Run()
	if err != nil || result.DKIM2Outcome != "retire-eligible" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

// TestRemovedCompositeKeyTypesAreRejected proves --keytype composite fails
// closed at option parsing with guidance toward the remaining values.
func TestRemovedCompositeKeyTypesAreRejected(t *testing.T) {
	for _, keyType := range []string{"composite", "COMPOSITE"} {
		opts, err := cli.Parse([]string{"--mode", "dkim2", "--auto", "--update-dns", "--keytype", keyType})
		if err == nil || opts != nil || !strings.Contains(err.Error(), "use all") || !strings.Contains(err.Error(), "both") {
			t.Fatalf("--keytype %s accepted: %v", keyType, err)
		}
	}
}

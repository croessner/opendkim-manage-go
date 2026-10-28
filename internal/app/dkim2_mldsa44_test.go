package app

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/opendkim-manage-go/internal/cli"
	"github.com/croessner/opendkim-manage-go/internal/config"
	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
	"github.com/croessner/opendkim-manage-go/internal/dnsupdate"
	"github.com/croessner/opendkim-manage-go/internal/types"
)

// allAlgorithms is the RSA, Ed25519, and ML-DSA-44 set requested by
// --keytype all.
var allAlgorithms = []dkim2model.Algorithm{
	dkim2model.AlgorithmRSASHA256, dkim2model.AlgorithmEd25519SHA256, dkim2model.AlgorithmMLDSA44,
}

// mldsa44PKCS8SeedPrefix independently pins the seed-only ML-DSA-44 PKCS#8
// prefix (OID 2.16.840.1.101.3.4.3.17, [0] IMPLICIT 32-byte seed).
var mldsa44PKCS8SeedPrefix = []byte{
	0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
	0x03, 0x11, 0x04, 0x22, 0x80, 0x20,
}

// mldsa44Records counts records carrying the pure ML-DSA-44 key type and
// fails the test when one of them is not the exact h=-free record shape.
func mldsa44Records(t *testing.T, records []dnsupdate.ExpectedTXT) int {
	t.Helper()
	count := 0
	for _, record := range records {
		if !strings.Contains(record.Content, "k=mldsa44;") {
			continue
		}
		count++
		encoded, found := strings.CutPrefix(record.Content, "v=DKIM1; k=mldsa44; p=")
		raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if !found || len(encoded) != 1752 || err != nil || len(raw) != dkim2model.MLDSA44PublicKeyBytes {
			t.Fatalf("mldsa44 record is not exact: %.40q", record.Content)
		}
	}
	return count
}

// profileAlgorithms returns the canonically ordered algorithms of one profile.
func profileAlgorithms(generation *dkim2model.Generation, profileID string) []dkim2model.Algorithm {
	credentials := credentialsForProfile(generation, profileID)
	algorithms := make([]dkim2model.Algorithm, len(credentials))
	for index, credential := range credentials {
		algorithms[index] = credential.Algorithm()
	}
	slices.SortFunc(algorithms, dkim2model.CompareAlgorithms)
	return algorithms
}

// newMLDSA44CampaignHarness configures an automatic run over current with a
// recording DNS publisher.
func newMLDSA44CampaignHarness(t *testing.T, current *dkim2model.Generation, opts *cli.Options) (*DKIM2Manager, *fakeRotationRepository, *recordingRotationPublisher) {
	t.Helper()
	manager, repository, _, _ := newExtensionCampaignHarness(t, current, opts)
	publisher := &recordingRotationPublisher{inner: &fakeRotationPublisher{events: repository.events}}
	manager.newRotationPublisher = func(*config.Config) (dkim2RotationPublisher, error) { return publisher, nil }
	return manager, repository, publisher
}

// TestDKIM2CreateAllPublishesMLDSA44Credential proves --create --keytype all
// stores distinct RSA, Ed25519, and ML-DSA-44 credentials with seed-only
// PKCS#8 custody and publishes the exact k=mldsa44 record without h=.
func TestDKIM2CreateAllPublishesMLDSA44Credential(t *testing.T) {
	repository := &fakeGenerationRepository{}
	defer repository.close()
	var records []dnsupdate.ExpectedTXT
	manager := testDKIM2Manager(repository, &cli.Options{
		Create: true, Domains: []string{"example.test"}, KeyType: "all", Size: 2048, Yes: true, UpdateDNS: true,
	})
	manager.dns = fakeDKIM2DNSUpdater{add: func(zone, selectorName, content, subdomain string) error {
		if zone != "example.test" || subdomain != "" {
			t.Fatalf("unexpected DNS update zone %q subdomain %q", zone, subdomain)
		}
		records = append(records, dnsupdate.ExpectedTXT{Owner: selectorName, Content: content})
		return nil
	}}
	if _, err := manager.Run(); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	published := repository.published
	if published == nil || len(published.Profiles()) != 1 {
		t.Fatal("create did not publish one profile")
	}
	if algorithms := profileAlgorithms(published, published.Profiles()[0].ID()); !slices.Equal(algorithms, allAlgorithms) {
		t.Fatalf("created algorithms = %v", algorithms)
	}
	selectors := map[string]struct{}{}
	for _, credential := range published.Credentials() {
		selectors[credential.Selector()] = struct{}{}
	}
	if len(selectors) != 3 || len(records) != 3 || mldsa44Records(t, records) != 1 {
		t.Fatalf("selectors=%d records=%d", len(selectors), len(records))
	}
	materials := published.KeyMaterials()
	defer closeMaterials(materials)
	for _, material := range materials {
		if material.Algorithm() != dkim2model.AlgorithmMLDSA44 {
			continue
		}
		private := material.PrivatePKCS8DER()
		if len(private) != len(mldsa44PKCS8SeedPrefix)+32 || !bytes.HasPrefix(private, mldsa44PKCS8SeedPrefix) {
			t.Fatal("ML-DSA-44 key material is not seed-only PKCS#8")
		}
		clear(private)
	}
}

// TestDKIM2AutoAllCampaignAddsMLDSA44ToEveryBinding is the extension campaign
// reproducer: --auto --keytype all rotates every active binding, due or not,
// into fresh RSA, Ed25519, and ML-DSA-44 keys in one activated generation,
// and a rerun after activation is idle.
func TestDKIM2AutoAllCampaignAddsMLDSA44ToEveryBinding(t *testing.T) {
	current := extensionCampaignGeneration(t)
	manager, repository, publisher := newMLDSA44CampaignHarness(t, current,
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 2048, KeyType: "all"})
	defer repository.close()

	result, err := manager.Run()
	if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated {
		t.Fatalf("all campaign result=%#v err=%v", result, err)
	}
	if repository.stageCalls != 1 || repository.commitCalls != 1 || len(publisher.records) != 9 ||
		mldsa44Records(t, publisher.records) != 3 {
		t.Fatalf("stage=%d commit=%d records=%d", repository.stageCalls, repository.commitCalls, len(publisher.records))
	}
	candidate := repository.pending
	for _, profile := range candidate.Profiles() {
		if algorithms := profileAlgorithms(candidate, profile.ID()); !slices.Equal(algorithms, allAlgorithms) {
			t.Fatalf("%s algorithms = %v", profile.ID(), algorithms)
		}
		for _, credential := range credentialsForProfile(candidate, profile.ID()) {
			if _, reused := current.CredentialByDomainSelector(profile.SigningDomain(), credential.Selector()); reused {
				t.Fatal("all campaign kept a source selector")
			}
		}
	}

	promoteActivatedCandidate(repository)
	publisher.records = nil
	result, err = manager.Run()
	if err != nil || repository.stageCalls != 1 || repository.commitCalls != 1 || repository.pending != nil ||
		result.DKIM2Outcome != DKIM2OutcomeReconciled && result.DKIM2Outcome != DKIM2OutcomeIdle {
		t.Fatalf("rerun result=%#v stage=%d err=%v", result, repository.stageCalls, err)
	}
	if mldsa44Records(t, publisher.records) != 3 {
		t.Fatal("idle rerun did not reconcile the current mldsa44 records")
	}
}

// TestDKIM2AutoAllCampaignDryRunPerformsNoWrites proves the extension
// campaign plans in memory without staging, DNS, TSIG, or retention.
func TestDKIM2AutoAllCampaignDryRunPerformsNoWrites(t *testing.T) {
	manager, repository, _ := newMLDSA44CampaignHarness(t, extensionCampaignGeneration(t),
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 2048, KeyType: "all", DryRun: true})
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

// TestDKIM2AutoAllCampaignResumesStoredCandidate proves an interrupted
// extension campaign resumes the exact staged candidate without new keys,
// with the same --keytype and through the daily --auto job, and that
// --keytype both never adopts the stored all candidate.
func TestDKIM2AutoAllCampaignResumesStoredCandidate(t *testing.T) {
	for _, keyType := range []string{"all", "", "both"} {
		t.Run("keytype="+keyType, func(t *testing.T) {
			manager, repository, publisher := newMLDSA44CampaignHarness(t, extensionCampaignGeneration(t),
				&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 2048, KeyType: "all"})
			defer repository.close()
			publisher.inner.failAt = 5
			if _, err := manager.Run(); err == nil || repository.stageCalls != 1 || repository.commitCalls != 0 {
				t.Fatalf("interrupted campaign stage=%d commit=%d err=%v", repository.stageCalls, repository.commitCalls, err)
			}
			manager.opts.KeyType = keyType
			publisher.inner.failAt = 0
			publisher.records = nil
			random := &forbiddenRandom{}
			manager.random = random
			result, err := manager.Run()
			if keyType == "both" {
				if err == nil || repository.commitCalls != 0 || len(publisher.records) != 0 || random.reads != 0 {
					t.Fatalf("mismatched resume commit=%d records=%d err=%v", repository.commitCalls, len(publisher.records), err)
				}
				return
			}
			if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated || repository.stageCalls != 1 ||
				repository.commitCalls != 1 || random.reads != 0 {
				t.Fatalf("resume result=%#v stage=%d commit=%d random=%d err=%v",
					result, repository.stageCalls, repository.commitCalls, random.reads, err)
			}
		})
	}
}

// TestDKIM2AutoCampaignNeverDropsMLDSA44 proves a narrower campaign over
// bindings that already carry ML-DSA-44 fails closed before randomness,
// staging, or DNS.
func TestDKIM2AutoCampaignNeverDropsMLDSA44(t *testing.T) {
	for _, keyType := range []string{"both", "ed25519", "rsa"} {
		t.Run(keyType, func(t *testing.T) {
			current := rotationGenerationBindings(t, []rotationBindingSpec{
				{domain: "one.example", suffix: "origin", algorithms: allAlgorithms},
			})
			manager, repository, publisher := newMLDSA44CampaignHarness(t, current,
				&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 2048, KeyType: keyType})
			defer repository.close()
			random := &forbiddenRandom{}
			manager.random = random
			_, err := manager.Run()
			if err == nil || !strings.Contains(err.Error(), "ML-DSA-44") || repository.stageCalls != 0 ||
				len(publisher.records) != 0 || random.reads != 0 {
				t.Fatalf("narrowing campaign stage=%d records=%d random=%d err=%v",
					repository.stageCalls, len(publisher.records), random.reads, err)
			}
		})
	}
}

// TestDKIM2AutoAllCampaignReplacesRetiredComposite proves one --keytype all
// campaign replaces a composite-carrying generation with fresh RSA, Ed25519,
// and pure ML-DSA-44 keys and publishes no composite record.
func TestDKIM2AutoAllCampaignReplacesRetiredComposite(t *testing.T) {
	manager, repository, publisher, _ := newRetiredCompositeHarness(t,
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 2048, KeyType: "all"})
	defer repository.close()

	result, err := manager.Run()
	if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated {
		t.Fatalf("composite replacement result=%#v err=%v", result, err)
	}
	if len(publisher.records) != 9 || compositeRecords(publisher.records) != 0 || mldsa44Records(t, publisher.records) != 3 {
		t.Fatalf("records=%d composite=%d", len(publisher.records), compositeRecords(publisher.records))
	}
	for _, profile := range repository.pending.Profiles() {
		if algorithms := profileAlgorithms(repository.pending, profile.ID()); !slices.Equal(algorithms, allAlgorithms) {
			t.Fatalf("%s algorithms = %v", profile.ID(), algorithms)
		}
	}
}

// TestDKIM2DailyAutoRotatesDueMLDSA44Binding proves the daily --auto without
// --keytype rotates a due binding with ML-DSA-44 into fresh keys of the same
// three-algorithm set.
func TestDKIM2DailyAutoRotatesDueMLDSA44Binding(t *testing.T) {
	current := rotationGenerationBindings(t, []rotationBindingSpec{
		{domain: "one.example", suffix: "origin", algorithms: allAlgorithms},
	})
	manager, repository, publisher := newMLDSA44CampaignHarness(t, current,
		&cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 2048})
	defer repository.close()
	manager.now = func() time.Time { return time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC) }

	result, err := manager.Run()
	if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated || len(publisher.records) != 3 ||
		mldsa44Records(t, publisher.records) != 1 {
		t.Fatalf("daily result=%#v records=%d err=%v", result, len(publisher.records), err)
	}
	if algorithms := profileAlgorithms(repository.pending, "profile-origin"); !slices.Equal(algorithms, allAlgorithms) {
		t.Fatalf("rotated algorithms = %v", algorithms)
	}
}

// TestDKIM2ManualRotationAddsMLDSA44WithKeyTypeAll proves --rotate --keytype
// all extends one dual binding with a fresh ML-DSA-44 credential, while a
// rotation that would drop ML-DSA-44 fails closed before staging.
func TestDKIM2ManualRotationAddsMLDSA44WithKeyTypeAll(t *testing.T) {
	for _, test := range []struct {
		name    string
		current []dkim2model.Algorithm
		keyType string
		accept  bool
	}{
		{name: "extend dual", current: bothAlgorithms, keyType: "all", accept: true},
		{name: "keep all", current: allAlgorithms, accept: true},
		{name: "drop mldsa44", current: allAlgorithms, keyType: "both"},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, repository, events := newRotationHarness(t, rotationGeneration(t, test.current),
				&cli.Options{Rotate: true, Domains: []string{"example.test"}, UpdateDNS: true, Yes: true, Size: 2048, KeyType: test.keyType})
			defer repository.close()
			publisher := &recordingRotationPublisher{inner: &fakeRotationPublisher{events: events}}
			manager.newRotationPublisher = func(*config.Config) (dkim2RotationPublisher, error) { return publisher, nil }
			manager.newRotationProof = func(*config.Config) (dkim2RotationProof, error) { return &fakeRotationProof{events: events}, nil }
			result, err := manager.Run()
			if !test.accept {
				if err == nil || repository.stageCalls != 0 || len(publisher.records) != 0 {
					t.Fatalf("dropping rotation err=%v stage=%d records=%d", err, repository.stageCalls, len(publisher.records))
				}
				return
			}
			if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated || len(publisher.records) != 3 ||
				mldsa44Records(t, publisher.records) != 1 {
				t.Fatalf("result=%#v records=%d err=%v", result, len(publisher.records), err)
			}
		})
	}
}

// TestDKIM2VerifyCredentialProvesExactMLDSA44Record proves activation proof
// accepts only the exact ML-DSA-44 record of the stored credential.
func TestDKIM2VerifyCredentialProvesExactMLDSA44Record(t *testing.T) {
	current := rotationGeneration(t, allAlgorithms)
	defer func() { _ = current.Close() }()
	var credential dkim2model.Credential
	for _, candidate := range current.Credentials() {
		if candidate.Algorithm() == dkim2model.AlgorithmMLDSA44 {
			credential = candidate
		}
	}
	other := rotationGeneration(t, []dkim2model.Algorithm{dkim2model.AlgorithmMLDSA44})
	defer func() { _ = other.Close() }()
	manager := testDKIM2Manager(&fakeGenerationRepository{}, &cli.Options{})
	for _, test := range []struct {
		record string
		accept bool
	}{
		{record: dnsRecord(credential), accept: true},
		{record: dnsRecord(other.Credentials()[0])},
		{record: strings.Replace(dnsRecord(credential), "k=mldsa44", "k=ed25519", 1)},
	} {
		manager.lookupTXT = func(string) ([]string, error) { return []string{test.record}, nil }
		if err := manager.verifyCredential(credential, "example.test"); test.accept != (err == nil) {
			t.Fatalf("verifyCredential accept=%v err=%v", test.accept, err)
		}
	}
	if !strings.HasPrefix(dnsRecord(credential), "v=DKIM1; k=mldsa44; p=") {
		t.Fatal("print-dns record is not the exact mldsa44 form")
	}
}

// TestNewManagerRejectsKeyTypeAllInOpenDKIMMode proves legacy OpenDKIM mode
// cannot select ML-DSA-44 through --keytype all or global.keytype: all.
func TestNewManagerRejectsKeyTypeAllInOpenDKIMMode(t *testing.T) {
	for _, test := range []struct {
		configured types.DKIMKeyType
		flag       string
	}{
		{configured: types.DKIMKeyTypeBoth, flag: "all"},
		{configured: types.DKIMKeyTypeAll},
	} {
		cfg := &config.Config{
			LDAP: config.LDAPConfig{URI: "ldaps://ldap.example/ou=dkim"}, Scheme: types.DefaultScheme(),
			KeyType: test.configured,
		}
		manager, err := NewManager(cfg, &cli.Options{KeyType: test.flag})
		if err == nil || manager != nil || !strings.Contains(err.Error(), "requires --mode dkim2") {
			t.Fatalf("legacy manager accepted key type all: %v", err)
		}
	}
}

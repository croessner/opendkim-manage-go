package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/croessner/opendkim-manage-go/internal/cli"
	"github.com/croessner/opendkim-manage-go/internal/config"
	"github.com/croessner/opendkim-manage-go/internal/dnsupdate"
	"github.com/croessner/opendkim-manage-go/internal/types"
)

// fakePolicyPublisher records every phase-one read and phase-two write.
type fakePolicyPublisher struct {
	states    map[string]dnsupdate.DomainPolicyState
	zoneErr   map[string]bool
	writeErr  map[string]error
	resolves  []string
	observes  []string
	publishes []string
	withdraws []string
}

// ResolveUpdateZone returns the domain apex unless a failure is configured.
func (f *fakePolicyPublisher) ResolveUpdateZone(_ context.Context, expected dnsupdate.ExpectedTXT) (string, error) {
	f.resolves = append(f.resolves, expected.Owner)
	if f.zoneErr[expected.Owner] {
		return "", dnsupdate.ErrPublishUncertain
	}
	return strings.TrimPrefix(expected.Owner, "_domainkey."), nil
}

// Observe returns the configured state for one owner.
func (f *fakePolicyPublisher) Observe(_ context.Context, expected dnsupdate.ExpectedTXT) (dnsupdate.DomainPolicyObservation, error) {
	f.observes = append(f.observes, expected.Owner)
	state, ok := f.states[expected.Owner]
	if !ok {
		return dnsupdate.DomainPolicyObservation{State: dnsupdate.PolicyUncertain}, dnsupdate.ErrPresenceUncertain
	}
	return dnsupdate.DomainPolicyObservation{State: state}, nil
}

// Publish records one strict write.
func (f *fakePolicyPublisher) Publish(_ context.Context, _ string, expected dnsupdate.ExpectedTXT, _ dnsupdate.DomainPolicyObservation) (dnsupdate.PublishResult, error) {
	f.publishes = append(f.publishes, expected.Owner)
	if err := f.writeErr[expected.Owner]; err != nil {
		return 0, err
	}
	return dnsupdate.PublishCreated, nil
}

// Withdraw records one managed-record removal.
func (f *fakePolicyPublisher) Withdraw(_ context.Context, _ string, expected dnsupdate.ExpectedTXT, _ dnsupdate.DomainPolicyObservation) (dnsupdate.DeleteResult, error) {
	f.withdraws = append(f.withdraws, expected.Owner)
	if err := f.writeErr[expected.Owner]; err != nil {
		return 0, err
	}
	return dnsupdate.DeleteRemoved, nil
}

// fakePolicyObserver returns fixed channel states and records every read.
type fakePolicyObserver struct {
	authoritative dnsupdate.DomainPolicyState
	recursive     dnsupdate.DomainPolicyState
	reads         int
}

// ObserveDomainPolicy returns the configured state of the selected channel.
func (f *fakePolicyObserver) ObserveDomainPolicy(_ context.Context, _ dnsupdate.ExpectedTXT, channel dnsupdate.ProofChannel) (dnsupdate.DomainPolicyObservation, error) {
	f.reads++
	if channel == dnsupdate.ProofRecursive {
		return dnsupdate.DomainPolicyObservation{State: f.recursive}, nil
	}
	return dnsupdate.DomainPolicyObservation{State: f.authoritative}, nil
}

// fakePolicyProof records the proven expectations.
type fakePolicyProof struct {
	proven [][]dnsupdate.ExpectedTXT
	err    error
}

// ProveAll records the batch and returns the configured outcome.
func (f *fakePolicyProof) ProveAll(_ context.Context, records []dnsupdate.ExpectedTXT) error {
	f.proven = append(f.proven, records)
	return f.err
}

// policyTestManager wires fakes into a DKIM2 manager with a deadline and a repository that must stay untouched.
func policyTestManager(opts *cli.Options, publisher *fakePolicyPublisher, observer *fakePolicyObserver, proof *fakePolicyProof) (*DKIM2Manager, *fakeGenerationRepository, *bytes.Buffer, *int) {
	repository := &fakeGenerationRepository{}
	manager := testDKIM2Manager(repository, opts)
	manager.cfg.DKIM2.RunTimeoutSeconds = 30
	output := &bytes.Buffer{}
	manager.out = output
	publisherConstructions := 0
	manager.newPolicyPublisher = func(*config.Config) (dkim2DomainPolicyPublisher, error) {
		publisherConstructions++
		if publisher == nil {
			return nil, errors.New("publisher must not be constructed")
		}
		return publisher, nil
	}
	manager.newPolicyObserver = func(*config.Config) (dkim2DomainPolicyObserver, error) {
		if observer == nil {
			return nil, errors.New("observer must not be constructed")
		}
		return observer, nil
	}
	manager.newRotationProof = func(*config.Config) (dkim2RotationProof, error) {
		if proof == nil {
			return nil, errors.New("proof must not be constructed")
		}
		return proof, nil
	}
	return manager, repository, output, &publisherConstructions
}

// TestDKIM2DomainPolicyShowReportsChannelsWithoutTSIGOrLDAP keeps show read-only, TSIG-free, and LDAP-free.
func TestDKIM2DomainPolicyShowReportsChannelsWithoutTSIGOrLDAP(t *testing.T) {
	observer := &fakePolicyObserver{authoritative: dnsupdate.PolicyStrictManaged, recursive: dnsupdate.PolicyAbsent}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyShow, Domains: []string{"b.example.test", "a.example.test"}}
	manager, repository, output, constructions := policyTestManager(opts, nil, observer, nil)
	if _, err := manager.Run(); err != nil {
		t.Fatal(err)
	}
	want := "DKIM2 domain-policy domain=a.example.test authoritative=strict-managed recursive=absent\n" +
		"DKIM2 domain-policy domain=b.example.test authoritative=strict-managed recursive=absent\n"
	if output.String() != want || *constructions != 0 || repository.loads != 0 || observer.reads != 4 {
		t.Fatalf("output=%q publisher constructions=%d LDAP loads=%d reads=%d", output.String(), *constructions, repository.loads, observer.reads)
	}
}

// TestDKIM2DomainPolicyStrictDryRunPlansWithoutWriteOrProof pins phase-one-only dry-run with the advisory.
func TestDKIM2DomainPolicyStrictDryRunPlansWithoutWriteOrProof(t *testing.T) {
	publisher := &fakePolicyPublisher{states: map[string]dnsupdate.DomainPolicyState{
		"_domainkey.a.example.test.": dnsupdate.PolicyAbsent,
		"_domainkey.b.example.test.": dnsupdate.PolicyStrictManaged,
	}}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyStrict, Domains: []string{"a.example.test", "b.example.test"}, UpdateDNS: true, DryRun: true}
	manager, repository, output, _ := policyTestManager(opts, publisher, nil, nil)
	if _, err := manager.Run(); err != nil {
		t.Fatal(err)
	}
	if len(publisher.publishes) != 0 || len(publisher.resolves) != 2 || len(publisher.observes) != 2 || repository.loads != 0 {
		t.Fatalf("dry-run wrote or skipped phase one: %#v", publisher)
	}
	text := output.String()
	for _, want := range []string{
		"Advisory: f=strict", "from_subdomain_forbidden",
		"domain=a.example.test state=absent planned=strict dry-run",
		"domain=b.example.test state=strict-managed planned=none dry-run",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("output lacks %q:\n%s", want, text)
		}
	}
}

// TestDKIM2DomainPolicyPhaseOneRefusalPreventsEveryWrite requires every refusal to stop before the first write.
func TestDKIM2DomainPolicyPhaseOneRefusalPreventsEveryWrite(t *testing.T) {
	for _, state := range []dnsupdate.DomainPolicyState{dnsupdate.PolicyForeign, dnsupdate.PolicyAmbiguous, dnsupdate.PolicyUncertain} {
		t.Run(state.String(), func(t *testing.T) {
			publisher := &fakePolicyPublisher{states: map[string]dnsupdate.DomainPolicyState{
				"_domainkey.a.example.test.": dnsupdate.PolicyAbsent,
				"_domainkey.b.example.test.": state,
			}}
			proof := &fakePolicyProof{}
			opts := &cli.Options{DomainPolicy: cli.DomainPolicyStrict, Domains: []string{"a.example.test", "b.example.test"}, UpdateDNS: true, Yes: true}
			manager, _, output, _ := policyTestManager(opts, publisher, nil, proof)
			if _, err := manager.Run(); err == nil {
				t.Fatal("refused classification succeeded")
			}
			if len(publisher.publishes) != 0 || len(proof.proven) != 0 {
				t.Fatalf("write before complete classification: %v", publisher.publishes)
			}
			if !strings.Contains(output.String(), "domain=b.example.test state="+state.String()+" result=refused") {
				t.Fatalf("refusal not reported:\n%s", output.String())
			}
		})
	}
	publisher := &fakePolicyPublisher{
		states:  map[string]dnsupdate.DomainPolicyState{"_domainkey.a.example.test.": dnsupdate.PolicyAbsent},
		zoneErr: map[string]bool{"_domainkey.b.example.test.": true},
	}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyStrict, Domains: []string{"a.example.test", "b.example.test"}, UpdateDNS: true, Yes: true}
	manager, _, _, _ := policyTestManager(opts, publisher, nil, &fakePolicyProof{})
	if _, err := manager.Run(); err == nil || len(publisher.publishes) != 0 {
		t.Fatalf("zone failure err=%v writes=%v", err, publisher.publishes)
	}
}

// TestDKIM2DomainPolicyStrictWritesThenProvesManagedRecords pins strict writes, foreign-strict handling, and dual-channel proof.
func TestDKIM2DomainPolicyStrictWritesThenProvesManagedRecords(t *testing.T) {
	publisher := &fakePolicyPublisher{states: map[string]dnsupdate.DomainPolicyState{
		"_domainkey.a.example.test.": dnsupdate.PolicyAbsent,
		"_domainkey.b.example.test.": dnsupdate.PolicyStrictManaged,
		"_domainkey.c.example.test.": dnsupdate.PolicyForeignStrict,
	}}
	proof := &fakePolicyProof{}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyStrict, Domains: []string{"c.example.test", "a.example.test", "b.example.test"}, UpdateDNS: true, Yes: true}
	manager, repository, output, _ := policyTestManager(opts, publisher, nil, proof)
	if _, err := manager.Run(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(publisher.publishes) != "[_domainkey.a.example.test.]" || repository.loads != 0 {
		t.Fatalf("writes=%v LDAP loads=%d", publisher.publishes, repository.loads)
	}
	if len(proof.proven) != 1 || len(proof.proven[0]) != 2 ||
		proof.proven[0][0].Owner != "_domainkey.a.example.test." || proof.proven[0][1].Owner != "_domainkey.b.example.test." {
		t.Fatalf("proof batch=%v", proof.proven)
	}
	for _, want := range []string{
		"domain=a.example.test result=published", "domain=b.example.test result=unchanged",
		"domain=c.example.test result=unchanged-foreign-strict",
	} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, output.String())
		}
	}
}

// TestDKIM2DomainPolicyWriteFailureStopsLaterWrites reports resumable and not-started domains after a failed write.
func TestDKIM2DomainPolicyWriteFailureStopsLaterWrites(t *testing.T) {
	publisher := &fakePolicyPublisher{
		states: map[string]dnsupdate.DomainPolicyState{
			"_domainkey.a.example.test.": dnsupdate.PolicyAbsent,
			"_domainkey.b.example.test.": dnsupdate.PolicyAbsent,
		},
		writeErr: map[string]error{"_domainkey.a.example.test.": dnsupdate.ErrPublishResumable},
	}
	proof := &fakePolicyProof{}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyStrict, Domains: []string{"a.example.test", "b.example.test"}, UpdateDNS: true, Yes: true}
	manager, _, output, _ := policyTestManager(opts, publisher, nil, proof)
	if _, err := manager.Run(); err == nil {
		t.Fatal("resumable write reported success")
	}
	if len(publisher.publishes) != 1 || len(proof.proven) != 0 {
		t.Fatalf("writes=%v proofs=%d", publisher.publishes, len(proof.proven))
	}
	for _, want := range []string{"domain=a.example.test result=resumable", "domain=b.example.test result=not-started"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, output.String())
		}
	}
}

// TestDKIM2DomainPolicyNoneWithdrawsAndOnlyObservesRecursive keeps none on authoritative readback with recursive observation only.
func TestDKIM2DomainPolicyNoneWithdrawsAndOnlyObservesRecursive(t *testing.T) {
	publisher := &fakePolicyPublisher{states: map[string]dnsupdate.DomainPolicyState{
		"_domainkey.a.example.test.": dnsupdate.PolicyStrictManaged,
		"_domainkey.b.example.test.": dnsupdate.PolicyAbsent,
	}}
	observer := &fakePolicyObserver{recursive: dnsupdate.PolicyStrictManaged}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyNone, Domains: []string{"a.example.test", "b.example.test"}, UpdateDNS: true, Yes: true}
	manager, _, output, _ := policyTestManager(opts, publisher, observer, nil)
	if _, err := manager.Run(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(publisher.withdraws) != "[_domainkey.a.example.test.]" || len(publisher.publishes) != 0 || observer.reads != 2 {
		t.Fatalf("withdraws=%v publishes=%v recursive reads=%d", publisher.withdraws, publisher.publishes, observer.reads)
	}
	if strings.Contains(output.String(), "Advisory") ||
		!strings.Contains(output.String(), "domain=a.example.test result=withdrawn recursive=strict-managed") {
		t.Fatalf("output:\n%s", output.String())
	}
}

// TestDKIM2DomainPolicyNoneRefusesForeignStrict never removes a foreign strict record.
func TestDKIM2DomainPolicyNoneRefusesForeignStrict(t *testing.T) {
	publisher := &fakePolicyPublisher{states: map[string]dnsupdate.DomainPolicyState{
		"_domainkey.a.example.test.": dnsupdate.PolicyForeignStrict,
	}}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyNone, Domains: []string{"a.example.test"}, UpdateDNS: true, Yes: true}
	manager, _, _, _ := policyTestManager(opts, publisher, &fakePolicyObserver{}, nil)
	if _, err := manager.Run(); err == nil || len(publisher.withdraws) != 0 {
		t.Fatalf("foreign strict withdrawal err=%v writes=%v", err, publisher.withdraws)
	}
}

// TestDKIM2DomainPolicyWriteRequiresAuthorization requires --yes or an affirmative prompt before any publisher exists.
func TestDKIM2DomainPolicyWriteRequiresAuthorization(t *testing.T) {
	for _, action := range []cli.DomainPolicyAction{cli.DomainPolicyStrict, cli.DomainPolicyNone} {
		t.Run(string(action), func(t *testing.T) {
			publisher := &fakePolicyPublisher{}
			opts := &cli.Options{DomainPolicy: action, Domains: []string{"a.example.test"}, UpdateDNS: true}
			manager, _, _, constructions := policyTestManager(opts, publisher, &fakePolicyObserver{}, &fakePolicyProof{})
			if _, err := manager.Run(); !errors.Is(err, errConfirmationRequired) || *constructions != 0 {
				t.Fatalf("err=%v publisher constructions=%d", err, *constructions)
			}
			opts.Interactive = true
			manager.in = strings.NewReader("n\n")
			if _, err := manager.Run(); !errors.Is(err, errConfirmationRequired) || *constructions != 0 {
				t.Fatalf("declined prompt err=%v publisher constructions=%d", err, *constructions)
			}
		})
	}
}

// TestDKIM2DomainPolicyCommandValidation bounds and canonicalises the domain set and forbids key scope.
func TestDKIM2DomainPolicyCommandValidation(t *testing.T) {
	tooMany := make([]string, maxDomainPolicyDomains+1)
	for index := range tooMany {
		tooMany[index] = fmt.Sprintf("d%d.example.test", index)
	}
	cases := map[string]*cli.Options{
		"too many domains":   {DomainPolicy: cli.DomainPolicyShow, Domains: tooMany},
		"duplicate domain":   {DomainPolicy: cli.DomainPolicyShow, Domains: []string{"a.example.test", "a.example.test"}},
		"non-canonical case": {DomainPolicy: cli.DomainPolicyShow, Domains: []string{"A.example.test"}},
		"U-label":            {DomainPolicy: cli.DomainPolicyShow, Domains: []string{"bücher.example.test"}},
		"selector":           {DomainPolicy: cli.DomainPolicyShow, Domains: []string{"a.example.test"}, Selectors: []string{"s1"}},
		"strict without DNS": {DomainPolicy: cli.DomainPolicyStrict, Domains: []string{"a.example.test"}, Yes: true},
		"show with DNS":      {DomainPolicy: cli.DomainPolicyShow, Domains: []string{"a.example.test"}, UpdateDNS: true},
		"owner too long":     {DomainPolicy: cli.DomainPolicyShow, Domains: []string{strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + ".test"}},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			manager, _, _, _ := policyTestManager(opts, &fakePolicyPublisher{}, &fakePolicyObserver{}, &fakePolicyProof{})
			if _, err := manager.Run(); err == nil {
				t.Fatal("invalid domain policy command accepted")
			}
		})
	}
	opts := &cli.Options{DomainPolicy: cli.DomainPolicyShow, Domains: tooMany[:maxDomainPolicyDomains]}
	manager, _, _, _ := policyTestManager(opts, nil, &fakePolicyObserver{}, nil)
	if _, err := manager.Run(); err != nil {
		t.Fatalf("bounded domain set rejected: %v", err)
	}
}

// TestNewDKIM2ManagerDefersTSIGForDomainPolicyWrites proves policy writes never construct the eager TSIG-reading DNS writer.
func TestNewDKIM2ManagerDefersTSIGForDomainPolicyWrites(t *testing.T) {
	cfg := validFactoryConfig()
	cfg.Global.Mode = types.ModeDKIM2
	cfg.Global.ExpireAfter = 365
	cfg.Global.KeyType = "ed25519"
	cfg.Global.CNAMESelectorRSAPrefix = "rsa-"
	cfg.Global.CNAMESelectorED25519Prefix = "ed-"
	cfg.LDAP.DomainAttribute = "associatedDomain"
	cfg.DNS.TTL = 300
	cfg.DNS.TSIGKeyName = "synthetic-key"
	cfg.DNS.TSIGKeyFile = t.TempDir() + "/missing-synthetic-key"
	for _, action := range []cli.DomainPolicyAction{cli.DomainPolicyStrict, cli.DomainPolicyNone} {
		manager, err := NewDKIM2Manager(cfg, &cli.Options{DomainPolicy: action, Domains: []string{"example.test"}, UpdateDNS: true, Yes: true})
		if err != nil {
			t.Fatalf("%s opened TSIG material at construction: %v", action, err)
		}
		if manager.dns != nil {
			t.Fatalf("%s constructed the legacy DNS writer", action)
		}
		_ = manager.Close()
	}
	if manager, err := NewDKIM2Manager(cfg, &cli.Options{Create: true, Domains: []string{"example.test"}, UpdateDNS: true, Yes: true}); err == nil {
		_ = manager.Close()
		t.Fatal("control case did not read the missing TSIG file")
	}
}

// ProveAllOnce records a single final proof using the same scripted outcome.
func (f *fakePolicyProof) ProveAllOnce(ctx context.Context, records []dnsupdate.ExpectedTXT) error {
	return f.ProveAll(ctx, records)
}

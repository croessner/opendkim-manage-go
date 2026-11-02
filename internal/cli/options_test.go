package cli

import (
	"strings"
	"testing"

	"github.com/croessner/opendkim-manage-go/internal/types"
)

func TestParseDryRunAndYes(t *testing.T) {
	opts, err := Parse([]string{"--create", "--domain", "example.org", "--dry-run", "--yes"})
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if !opts.DryRun {
		t.Fatal("expected dry-run to be enabled")
	}
	if !opts.Yes {
		t.Fatal("expected yes to be enabled")
	}
}

func TestParseAcceptsNativeDKIM2RotationForms(t *testing.T) {
	opts, err := Parse([]string{
		"--mode", "dkim2", "--rotate", "--domain", "example.test", "--update-dns",
		"--prepare-only", "--resume-generation", "42",
	})
	if err != nil {
		t.Fatalf("parse DKIM2 rotation: %v", err)
	}
	if !opts.Rotate || !opts.PrepareOnly || !opts.ResumeGenerationSet || opts.ResumeGeneration != 42 {
		t.Fatalf("rotation controls were not retained: %#v", opts)
	}
}

// TestParseAcceptsNativeDKIM2CreateResume keeps explicit create recovery scoped to native mode.
func TestParseAcceptsNativeDKIM2CreateResume(t *testing.T) {
	opts, err := Parse([]string{"--mode", "dkim2", "--create", "--domain", "example.test", "--resume-generation", "2", "--dry-run"})
	if err != nil {
		t.Fatalf("parse native create recovery: %v", err)
	}
	if !opts.Create || !opts.ResumeGenerationSet || opts.ResumeGeneration != 2 || !opts.DryRun {
		t.Fatal("create recovery intent was not preserved")
	}
	if err := opts.ValidateForMode(types.ModeDKIM2); err != nil {
		t.Fatal(err)
	}
	if err := opts.ValidateForMode(types.ModeOpenDKIM); err == nil {
		t.Fatal("OpenDKIM mode accepted native create recovery")
	}
	for _, args := range [][]string{
		{"--create", "--domain", "example.test", "--resume-generation", "2", "--prepare-only"},
		{"--create", "--domain", "example.test", "--resume-generation", "2", "--rotate"},
		{"--list", "--resume-generation", "2"},
		{"--active", "--selectorname", "selector", "--resume-generation", "2"},
	} {
		if _, err := Parse(args); err == nil {
			t.Fatal("incompatible command accepted native create recovery")
		}
	}
}

func TestParseRejectsNoncanonicalGenerationArguments(t *testing.T) {
	for _, flag := range []string{"--resume-generation", "--retire-generation", "--rollback-from-generation"} {
		for _, value := range []string{"", "0", "00", "+1", " 1", "1 "} {
			_, err := Parse([]string{"--list", flag + "=" + value})
			if err == nil {
				t.Fatalf("%s accepted %q", flag, value)
			}
		}
	}
}

func TestValidateForModePreservesOpenDKIMRotateScope(t *testing.T) {
	opts, err := Parse([]string{"--rotate", "--domain", "example.test"})
	if err != nil {
		t.Fatalf("generic parse unexpectedly rejected deferred scope: %v", err)
	}
	if err := opts.ValidateForMode(types.ModeOpenDKIM); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("OpenDKIM rotation scope error = %v", err)
	}
	if err := opts.ValidateForMode(types.ModeDKIM2); err != nil {
		t.Fatalf("DKIM2 rotation scope rejected: %v", err)
	}
}

func TestParseRetirementAttestationsAreBooleanAndScoped(t *testing.T) {
	flags := []string{
		"--attest-runtime-reload", "--attest-readiness", "--attest-queues",
		"--attest-emitted-signatures", "--attest-external-verification",
		"--attest-backup", "--attest-rollback-authority",
	}
	args := append([]string{"--retire-generation", "7", "--domain", "example.test", "--update-dns"}, flags...)
	opts, err := Parse(args)
	if err != nil {
		t.Fatalf("parse retirement: %v", err)
	}
	if opts.RetireGeneration != 7 || !opts.AllRetirementAttestations() {
		t.Fatalf("retirement controls incomplete: %#v", opts)
	}
	if _, err := Parse([]string{"--list", "--attest-backup"}); err == nil {
		t.Fatal("attestation outside retirement was accepted")
	}
	for _, flag := range flags {
		for _, value := range []string{"true", "false"} {
			if _, err := Parse([]string{"--retire-generation", "7", "--domain", "example.test", "--update-dns", flag + "=" + value}); err == nil {
				t.Fatalf("presence-only attestation accepted value syntax %s=%s", flag, value)
			}
		}
	}
}

func TestParseRejectsEveryPositionalArgumentAfterFlagParsing(t *testing.T) {
	for _, args := range [][]string{
		{"unexpected"},
		{"--list", "unexpected"},
		{"--retire-generation", "7", "--domain", "example.test", "--update-dns", "--attest-runtime-reload", "false"},
	} {
		if _, err := Parse(args); err == nil {
			t.Fatalf("positional argument accepted: %q", args)
		}
	}
}

func TestParseTracksExplicitZeroMaxRevoked(t *testing.T) {
	opts, err := Parse([]string{"--list", "--max-revoked", "0"})
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if !opts.MaxRevokedSet || opts.MaxRevoked != 0 {
		t.Fatalf("explicit zero was not preserved: set=%t value=%d", opts.MaxRevokedSet, opts.MaxRevoked)
	}
}

func TestParseObserveIsDKIM2OnlyAndPrimary(t *testing.T) {
	opts, err := Parse([]string{"--mode", "dkim2", "--observe", "--domain", "example.test"})
	if err != nil || !opts.Observe {
		t.Fatalf("observe parse options=%#v err=%v", opts, err)
	}
	if err := opts.ValidateForMode(types.ModeDKIM2); err != nil {
		t.Fatalf("DKIM2 observe rejected: %v", err)
	}
	if err := opts.ValidateForMode(types.ModeOpenDKIM); err == nil {
		t.Fatal("OpenDKIM observe accepted")
	}
	if _, err := Parse([]string{"--observe", "--list", "--domain", "example.test"}); err == nil {
		t.Fatal("observe combined with another primary command")
	}
}

func TestParseRejectsAgeTogetherWithAnotherCommand(t *testing.T) {
	if _, err := Parse([]string{"--list", "--age", "1", "--selectorname", "s1"}); err == nil {
		t.Fatal("expected mutually exclusive command error")
	}
}

func TestParseRejectsAgeWithoutValue(t *testing.T) {
	if _, err := Parse([]string{"--age", "--selectorname", "s1"}); err == nil {
		t.Fatal("expected --age without a value to fail")
	}
}

func TestParseRejectsTestKeyWithoutScope(t *testing.T) {
	if _, err := Parse([]string{"--testkey"}); err == nil {
		t.Fatal("expected --testkey without domain or selector to fail")
	}
}

func TestParseModeOverrideIsExactAndOptional(t *testing.T) {
	opts, err := Parse([]string{"--list"})
	if err != nil {
		t.Fatalf("parse default: %v", err)
	}
	if opts.ModeSet {
		t.Fatal("mode unexpectedly marked as explicitly set")
	}
	if got := opts.EffectiveMode(types.ModeOpenDKIM); got != types.ModeOpenDKIM {
		t.Fatalf("effective default mode = %q", got)
	}

	opts, err = Parse([]string{"--list", "--mode", "dkim2"})
	if err != nil {
		t.Fatalf("parse DKIM2 override: %v", err)
	}
	if !opts.ModeSet || opts.Mode != types.ModeDKIM2 {
		t.Fatalf("mode override not retained: set=%t mode=%q", opts.ModeSet, opts.Mode)
	}

	for _, value := range []string{"", "DKIM2", " dkim2", "future"} {
		if _, err := Parse([]string{"--list", "--mode=" + value}); err == nil {
			t.Fatalf("expected exact mode value %q to fail", value)
		}
	}
}

// TestParseAcceptsKeyTypeAllForTheMLDSA44Campaign proves --keytype all is
// normalized and selects the DKIM2-only RSA, Ed25519, and ML-DSA-44 set.
func TestParseAcceptsKeyTypeAllForTheMLDSA44Campaign(t *testing.T) {
	opts, err := Parse([]string{"--mode", "dkim2", "--auto", "--update-dns", "--keytype", "ALL", "--dry-run"})
	if err != nil {
		t.Fatalf("parse --keytype all: %v", err)
	}
	if opts.KeyType != "all" || opts.EffectiveKeyType(types.DKIMKeyTypeBoth) != types.DKIMKeyTypeAll ||
		!opts.EffectiveKeyType(types.DKIMKeyTypeBoth).RequiresDKIM2() {
		t.Fatalf("--keytype all was not retained: %q", opts.KeyType)
	}
}

// TestParseDomainPolicyCommandSurface pins the closed --domain-policy matrix.
func TestParseDomainPolicyCommandSurface(t *testing.T) {
	accepted := map[string][]string{
		"strict dry-run":     {"--mode", "dkim2", "--domain-policy", "strict", "--domain", "a.example.test", "--domain", "b.example.test", "--update-dns", "--dry-run"},
		"strict yes":         {"--domain-policy", "strict", "--domain", "example.test", "--update-dns", "--yes"},
		"strict interactive": {"--domain-policy", "strict", "--domain", "example.test", "--update-dns", "--interactive"},
		"none":               {"--domain-policy", "none", "--domain", "example.test", "--update-dns", "--yes"},
		"show":               {"--domain-policy", "show", "--domain", "example.test"},
	}
	for name, args := range accepted {
		t.Run(name, func(t *testing.T) {
			opts, err := Parse(args)
			if err != nil || !opts.DomainPolicy.Set() {
				t.Fatalf("options=%#v err=%v", opts, err)
			}
			if err := opts.ValidateForMode(types.ModeDKIM2); err != nil {
				t.Fatal(err)
			}
			if err := opts.ValidateForMode(types.ModeOpenDKIM); err == nil {
				t.Fatal("opendkim mode accepted --domain-policy")
			}
		})
	}
	rejected := map[string][]string{
		"unknown action":      {"--domain-policy", "Strict", "--domain", "example.test", "--update-dns"},
		"empty action":        {"--domain-policy=", "--domain", "example.test"},
		"missing domain":      {"--domain-policy", "strict", "--update-dns", "--yes"},
		"strict without DNS":  {"--domain-policy", "strict", "--domain", "example.test", "--yes"},
		"none without DNS":    {"--domain-policy", "none", "--domain", "example.test", "--dry-run"},
		"show with DNS":       {"--domain-policy", "show", "--domain", "example.test", "--update-dns"},
		"show with dry-run":   {"--domain-policy", "show", "--domain", "example.test", "--dry-run"},
		"show with yes":       {"--domain-policy", "show", "--domain", "example.test", "--yes"},
		"show interactive":    {"--domain-policy", "show", "--domain", "example.test", "--interactive"},
		"selector scope":      {"--domain-policy", "show", "--domain", "example.test", "--selectorname", "s1"},
		"key type scope":      {"--domain-policy", "show", "--domain", "example.test", "--keytype", "rsa"},
		"with create":         {"--domain-policy", "strict", "--create", "--domain", "example.test", "--update-dns"},
		"with rotate":         {"--domain-policy", "strict", "--rotate", "--domain", "example.test", "--update-dns"},
		"with observe":        {"--domain-policy", "show", "--observe", "--domain", "example.test"},
		"with list":           {"--domain-policy", "show", "--list", "--domain", "example.test"},
		"with prepare-only":   {"--domain-policy", "strict", "--prepare-only", "--domain", "example.test", "--update-dns"},
		"with resume":         {"--domain-policy", "strict", "--resume-generation", "2", "--domain", "example.test", "--update-dns"},
		"with retire":         {"--domain-policy", "none", "--retire-generation", "2", "--domain", "example.test", "--update-dns"},
		"with accept-any":     {"--domain-policy", "show", "--accept-any-domain", "--domain", "example.test"},
		"with force-active":   {"--domain-policy", "strict", "--force-active", "--domain", "example.test", "--update-dns"},
		"with rollback":       {"--domain-policy", "strict", "--rollback-from-generation", "3", "--domain", "example.test", "--update-dns"},
		"with attestation":    {"--domain-policy", "strict", "--attest-backup", "--domain", "example.test", "--update-dns"},
		"with resume-retire":  {"--domain-policy", "none", "--resume-retirement", "--domain", "example.test", "--update-dns"},
		"positional argument": {"--domain-policy", "show", "--domain", "example.test", "strict"},
	}
	for name, args := range rejected {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(args); err == nil {
				t.Fatalf("accepted %q", args)
			}
		})
	}
}

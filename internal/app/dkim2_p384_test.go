package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/croessner/opendkim-manage-go/internal/cli"
	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
)

// TestFourAlgorithmCampaign exercises the wire contract and interrupted publication barrier.
func TestFourAlgorithmCampaign(t *testing.T) {
	m, repo, publisher := newMLDSA44CampaignHarness(t, extensionCampaignGeneration(t), &cli.Options{Auto: true, UpdateDNS: true, Yes: true, Size: 3072, KeyType: "four"})
	defer repo.close()
	waits := 0
	m.waitPrepublication = func(_ context.Context, d time.Duration) error {
		waits++
		if d != 5*time.Second || repo.commitCalls != 0 || len(publisher.records) != 12 {
			t.Fatal("incorrect publication barrier")
		}
		if waits == 1 {
			return context.Canceled
		}
		return nil
	}
	if _, err := m.Run(); err == nil || repo.commitCalls != 0 || waits != 1 {
		t.Fatal("interrupted publication advanced or missed barrier", err)
	}
	publisher.records = nil
	result, err := m.Run()
	if err != nil || result.DKIM2Outcome != DKIM2OutcomeActivated || repo.stageCalls != 1 || repo.commitCalls != 1 || waits != 2 || mldsa44Records(t, publisher.records) != 3 {
		t.Fatal("resume failed", err)
	}
	points := 0
	for _, rr := range publisher.records {
		if value, ok := strings.CutPrefix(rr.Content, "v=DKIM1; k=nistp384; p="); ok {
			raw, err := base64.StdEncoding.Strict().DecodeString(value)
			if err != nil || len(raw) != 97 {
				t.Fatal("invalid DNS point encoding")
			}
			if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), raw); err != nil {
				t.Fatal("invalid curve point")
			}
			points++
		}
	}
	if points != 3 {
		t.Fatal("missing P-384 records")
	}
	for _, p := range repo.pending.Profiles() {
		if len(credentialsForProfile(repo.pending, p.ID())) != dkim2model.MaxCredentialsPerProfile {
			t.Fatal("incomplete binding")
		}
	}
}

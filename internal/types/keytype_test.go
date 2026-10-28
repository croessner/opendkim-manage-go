package types

import (
	"strings"
	"testing"
)

// TestDKIMKeyTypeRejectsRemovedCompositeValue proves the composite key type,
// which selected the retired mldsa44-ed25519-sha512 algorithm, fails closed
// with guidance while the remaining key types still round-trip.
func TestDKIMKeyTypeRejectsRemovedCompositeValue(t *testing.T) {
	got, err := ParseDKIMKeyType("composite")
	if err == nil || got != DKIMKeyTypeUnknown || !strings.Contains(err.Error(), "use all for RSA, Ed25519, and ML-DSA-44") ||
		!strings.Contains(err.Error(), "both, rsa, or ed25519") {
		t.Fatalf("ParseDKIMKeyType(composite) = %v, %v", got, err)
	}
	for value, want := range map[string]DKIMKeyType{"rsa": DKIMKeyTypeRSA, "ed25519": DKIMKeyTypeED25519, "both": DKIMKeyTypeBoth} {
		got, err := ParseDKIMKeyType(value)
		if err != nil || got != want || got.String() != value || got.RequiresDKIM2() {
			t.Fatalf("ParseDKIMKeyType(%q) = %v, %v", value, got, err)
		}
	}
}

// TestDKIMKeyTypeAllSelectsDKIM2OnlySet proves all round-trips and is the only
// key type flagged as DKIM2-only, because it includes ML-DSA-44.
func TestDKIMKeyTypeAllSelectsDKIM2OnlySet(t *testing.T) {
	got, err := ParseDKIMKeyType("all")
	if err != nil || got != DKIMKeyTypeAll || got.String() != "all" || !got.RequiresDKIM2() {
		t.Fatalf("ParseDKIMKeyType(all) = %v, %v", got, err)
	}
	for _, value := range []string{"mldsa44", "ALL", "pq"} {
		if _, err := ParseDKIMKeyType(value); err == nil {
			t.Fatalf("ParseDKIMKeyType(%q) accepted", value)
		}
	}
}

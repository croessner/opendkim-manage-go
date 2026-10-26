package types

import (
	"strings"
	"testing"
)

// TestDKIMKeyTypeRejectsRemovedCompositeValues proves the composite and all
// key types, which selected the retired mldsa44-ed25519-sha512 algorithm,
// fail closed with guidance while the remaining key types still round-trip.
func TestDKIMKeyTypeRejectsRemovedCompositeValues(t *testing.T) {
	for _, value := range []string{"composite", "all"} {
		got, err := ParseDKIMKeyType(value)
		if err == nil || got != DKIMKeyTypeUnknown || !strings.Contains(err.Error(), "use both, rsa, or ed25519") {
			t.Fatalf("ParseDKIMKeyType(%q) = %v, %v", value, got, err)
		}
	}
	for value, want := range map[string]DKIMKeyType{"rsa": DKIMKeyTypeRSA, "ed25519": DKIMKeyTypeED25519, "both": DKIMKeyTypeBoth} {
		got, err := ParseDKIMKeyType(value)
		if err != nil || got != want || got.String() != value {
			t.Fatalf("ParseDKIMKeyType(%q) = %v, %v", value, got, err)
		}
	}
}

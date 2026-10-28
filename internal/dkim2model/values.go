// Package dkim2model owns complete immutable DKIM2 datasource generations.
package dkim2model

import (
	"encoding/base64"
	"errors"
	"strings"
)

const (
	// SchemaVersion is the exact native DKIM2 datasource schema contract.
	SchemaVersion = "dkim2-datasource-v2"
	// MaxIdentifierBytes bounds every opaque administrative identifier.
	MaxIdentifierBytes = 128
)

var (
	// ErrInvalid identifies malformed or incomplete DKIM2 model input.
	ErrInvalid = errors.New("invalid DKIM2 model")
	// ErrClosed identifies access to cleared protected material.
	ErrClosed = errors.New("DKIM2 protected material is closed")
)

// Algorithm identifies one exact native signing algorithm.
type Algorithm string

const (
	// AlgorithmRSASHA256 identifies RSA with SHA-256.
	AlgorithmRSASHA256 Algorithm = "rsa-sha256"
	// AlgorithmEd25519SHA256 identifies Ed25519 with SHA-256.
	AlgorithmEd25519SHA256 Algorithm = "ed25519-sha256"
	// AlgorithmMLDSA44 identifies pure FIPS 204 ML-DSA-44. Private keys are
	// stored in the seed-only PKCS#8 form (OID 2.16.840.1.101.3.4.3.17) and
	// DNS records carry the raw 1312-byte FIPS 204 public-key encoding. The
	// signer, not this lifecycle manager, binds the DKIM2 context string.
	AlgorithmMLDSA44 Algorithm = "mldsa44"
	// AlgorithmMLDSA44Ed25519SHA512 identifies the LAMPS composite
	// ML-DSA-44 plus Ed25519 algorithm over SHA-512. It is retired: the
	// DKIM2 post-quantum construction is not settled, so no key of this
	// algorithm is generated or newly published. The value stays recognized
	// only transitionally, so a current generation that still stores such
	// credentials can be read, validated, observed, and replaced by an
	// RSA/Ed25519 successor.
	AlgorithmMLDSA44Ed25519SHA512 Algorithm = "mldsa44-ed25519-sha512"
)

// ErrRetiredAlgorithm reports that an operation would have to generate a new
// key of a retired algorithm. The binding must first be replaced through an
// explicit algorithm-set campaign that drops the retired algorithm.
var ErrRetiredAlgorithm = errors.New("DKIM2 binding carries a retired algorithm")

// algorithmOrder is the canonical order of every recognized algorithm:
// rsa-sha256, ed25519-sha256, mldsa44, then the retired
// mldsa44-ed25519-sha512. It is the single owner of algorithm ordering; the
// retired algorithm sorts last so the relative order of every stored
// credential set is unchanged.
var algorithmOrder = [...]Algorithm{
	AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmMLDSA44, AlgorithmMLDSA44Ed25519SHA512,
}

// MaxCredentialsPerProfile is the largest credential set of one stored
// profile, matching the DKIM2 datasource bound of at most one credential per
// algorithm and three per profile. A profile holds either RSA, Ed25519, and
// ML-DSA-44, or a stored RSA, Ed25519, and retired composite set; a replaced
// profile never keeps the retired composite, so no valid profile combines it
// with ML-DSA-44.
const MaxCredentialsPerProfile = 3

// CompareAlgorithms orders two algorithms by the canonical algorithm order;
// unknown values sort after every known algorithm.
func CompareAlgorithms(left, right Algorithm) int { return algorithmRank(left) - algorithmRank(right) }

// ParseAlgorithm parses one exact closed algorithm value.
func ParseAlgorithm(value string) (Algorithm, error) {
	algorithm := Algorithm(value)
	if !algorithm.Known() {
		return "", ErrInvalid
	}
	return algorithm, nil
}

// Known reports whether the algorithm belongs to the closed vocabulary that
// stored data may carry, including retired algorithms.
func (a Algorithm) Known() bool {
	for _, known := range algorithmOrder {
		if a == known {
			return true
		}
	}
	return false
}

// Retired reports whether the algorithm is recognized only for stored
// credentials and must never be generated or requested.
func (a Algorithm) Retired() bool { return a == AlgorithmMLDSA44Ed25519SHA512 }

// Generatable reports whether new keys of the algorithm may be generated,
// requested, and published.
func (a Algorithm) Generatable() bool { return a.Known() && !a.Retired() }

// ProfileUse identifies one exact administrative signing purpose.
type ProfileUse string

const (
	// ProfileUseOriginator selects originator signing.
	ProfileUseOriginator ProfileUse = "originator"
	// ProfileUseOrdinaryTransit selects ordinary-transit signing.
	ProfileUseOrdinaryTransit ProfileUse = "ordinary_transit"
	// ProfileUseNextDomainTransit selects next-domain-transit signing.
	ProfileUseNextDomainTransit ProfileUse = "next_domain_transit"
	// ProfileUseDeliveryStatus selects delivery-status signing.
	ProfileUseDeliveryStatus ProfileUse = "delivery_status"
)

// ParseProfileUse parses one exact closed profile-use value.
func ParseProfileUse(value string) (ProfileUse, error) {
	use := ProfileUse(value)
	if !use.Known() {
		return "", ErrInvalid
	}
	return use, nil
}

// Known reports whether the profile use belongs to the closed vocabulary.
func (u ProfileUse) Known() bool {
	return u == ProfileUseOriginator || u == ProfileUseOrdinaryTransit ||
		u == ProfileUseNextDomainTransit || u == ProfileUseDeliveryStatus
}

// SupportsNativeKeyCustody reports whether the bound DKIM2 signing bridge can
// project private-key material for this administrative profile use.
func (u ProfileUse) SupportsNativeKeyCustody() bool {
	return u == ProfileUseOriginator || u == ProfileUseOrdinaryTransit ||
		u == ProfileUseDeliveryStatus
}

// RecordStatus identifies one exact administrative record state.
type RecordStatus string

const (
	// RecordStatusActive permits an otherwise eligible record.
	RecordStatusActive RecordStatus = "active"
	// RecordStatusDisabled closes an administrative record.
	RecordStatusDisabled RecordStatus = "disabled"
)

// ParseRecordStatus parses one exact closed record status.
func ParseRecordStatus(value string) (RecordStatus, error) {
	status := RecordStatus(value)
	if !status.Known() {
		return "", ErrInvalid
	}
	return status, nil
}

// Known reports whether the status belongs to the closed vocabulary.
func (s RecordStatus) Known() bool {
	return s == RecordStatusActive || s == RecordStatusDisabled
}

// Rollout identifies one exact administrative rollout state.
type Rollout string

const (
	// RolloutEnforce permits signing after all other checks.
	RolloutEnforce Rollout = "enforce"
	// RolloutObserve resolves records without permitting signing.
	RolloutObserve Rollout = "observe"
	// RolloutOff disables the administrative binding.
	RolloutOff Rollout = "off"
)

// ParseRollout parses one exact closed rollout value.
func ParseRollout(value string) (Rollout, error) {
	rollout := Rollout(value)
	if !rollout.Known() {
		return "", ErrInvalid
	}
	return rollout, nil
}

// Known reports whether the rollout belongs to the closed vocabulary.
func (r Rollout) Known() bool {
	return r == RolloutEnforce || r == RolloutObserve || r == RolloutOff
}

// Compatibility identifies one exact compatibility contract.
type Compatibility string

const (
	// CompatibilityStrict preserves every restrictive DKIM2 rule.
	CompatibilityStrict Compatibility = "strict"
)

// ParseCompatibility parses the one supported compatibility value.
func ParseCompatibility(value string) (Compatibility, error) {
	compatibility := Compatibility(value)
	if !compatibility.Known() {
		return "", ErrInvalid
	}
	return compatibility, nil
}

// Known reports whether the compatibility policy is supported.
func (c Compatibility) Known() bool { return c == CompatibilityStrict }

// DatasetState identifies one exact immutable publication state.
type DatasetState string

const (
	// DatasetStateStaging identifies a complete unpublished candidate.
	DatasetStateStaging DatasetState = "staging"
	// DatasetStateCommitted identifies a published immutable generation.
	DatasetStateCommitted DatasetState = "committed"
)

// ParseDatasetState parses one exact closed dataset state.
func ParseDatasetState(value string) (DatasetState, error) {
	state := DatasetState(value)
	if !state.Known() {
		return "", ErrInvalid
	}
	return state, nil
}

// Known reports whether the dataset state belongs to the closed vocabulary.
func (s DatasetState) Known() bool {
	return s == DatasetStateStaging || s == DatasetStateCommitted
}

// ValidateIdentifier enforces the canonical administrative identifier grammar.
func ValidateIdentifier(value string) error {
	if len(value) == 0 || len(value) > MaxIdentifierBytes || !identifierEdge(value[0]) {
		return ErrInvalid
	}
	for index := 1; index < len(value); index++ {
		candidate := value[index]
		if !identifierEdge(candidate) && candidate != '.' &&
			candidate != '_' && candidate != '-' {
			return ErrInvalid
		}
	}
	return nil
}

// CanonicalDomain validates an ASCII LDH domain and returns lowercase form.
func CanonicalDomain(value string) (string, error) { return canonicalDNSName(value) }

// CanonicalSelector validates an ASCII LDH selector and returns lowercase form.
func CanonicalSelector(value string) (string, error) { return canonicalDNSName(value) }

// ValidateCanonicalDNSName requires an already-canonical lowercase ASCII LDH name.
func ValidateCanonicalDNSName(value string) error {
	canonical, err := canonicalDNSName(value)
	if err != nil || canonical != value {
		return ErrInvalid
	}
	return nil
}

// ValidateDomainSelector enforces the complete canonical DNS owner contract.
func ValidateDomainSelector(domain, selector string) error {
	if ValidateCanonicalDNSName(domain) != nil || ValidateCanonicalDNSName(selector) != nil {
		return ErrInvalid
	}
	presentation := selector + "._domainkey." + domain
	if len(presentation) > 253 {
		return ErrInvalid
	}
	selectorLabels := strings.Count(selector, ".") + 1
	domainLabels := strings.Count(domain, ".") + 1
	if selectorLabels+domainLabels+1 > 127 {
		return ErrInvalid
	}
	return nil
}

// canonicalDNSName validates one bounded non-root ASCII DNS name.
func canonicalDNSName(value string) (string, error) {
	if value == "" || len(value) > 253 {
		return "", ErrInvalid
	}
	labels := strings.Split(value, ".")
	if len(labels) == 0 || len(labels) > 127 {
		return "", ErrInvalid
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 ||
			!dnsEdge(label[0]) || !dnsEdge(label[len(label)-1]) {
			return "", ErrInvalid
		}
		for index := 1; index < len(label)-1; index++ {
			if !dnsEdge(label[index]) && label[index] != '-' {
				return "", ErrInvalid
			}
		}
	}
	return strings.ToLower(value), nil
}

// identifierEdge reports whether a byte is a lowercase ASCII letter or digit.
func identifierEdge(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

// dnsEdge reports whether a byte is an ASCII letter or digit.
func dnsEdge(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9'
}

// DNSKeyType returns the DNS-01 key-record k= token of the algorithm. The
// retired composite token stays mapped so records of already stored
// credentials keep exact expectations until they are retired.
func (a Algorithm) DNSKeyType() (string, bool) {
	switch a {
	case AlgorithmRSASHA256:
		return "rsa", true
	case AlgorithmEd25519SHA256:
		return "ed25519", true
	case AlgorithmMLDSA44:
		return string(AlgorithmMLDSA44), true
	case AlgorithmMLDSA44Ed25519SHA512:
		return string(AlgorithmMLDSA44Ed25519SHA512), true
	default:
		return "", false
	}
}

// AlgorithmForDNSKeyType maps one exact DNS-01 key-record k= token to its
// signing algorithm; an absent k= means rsa.
func AlgorithmForDNSKeyType(keyType string, present bool) (Algorithm, bool) {
	if !present {
		return AlgorithmRSASHA256, true
	}
	for _, algorithm := range algorithmOrder {
		if token, _ := algorithm.DNSKeyType(); token == keyType {
			return algorithm, true
		}
	}
	return "", false
}

// DNSHashAllowed reports whether a key record's h= value is acceptable for
// the algorithm. RSA and Ed25519 records may declare sha256; ML-DSA-44 and
// the composite algorithm fix their hashing, so their records carry no h=
// tag.
func (a Algorithm) DNSHashAllowed(hash string, present bool) bool {
	switch a {
	case AlgorithmRSASHA256, AlgorithmEd25519SHA256:
		return !present || hash == "sha256"
	case AlgorithmMLDSA44, AlgorithmMLDSA44Ed25519SHA512:
		return !present
	default:
		return false
	}
}

// DNSKeyRecord renders the canonical DNS-01 key-record content for one
// algorithm and its DNS p= bytes. RSA and Ed25519 keep their established
// h=sha256 form; ML-DSA-44 and composite records omit h=, so an ML-DSA-44
// record is exactly "v=DKIM1; k=mldsa44; p=<base64>". A retired composite record is
// rendered only as the exact expectation of an already stored credential for
// reconciliation, observation, proof, and value-aware retirement; no new
// composite credential exists to publish because none is ever generated.
func DNSKeyRecord(algorithm Algorithm, public []byte) (string, error) {
	keyType, known := algorithm.DNSKeyType()
	if !known || len(public) == 0 {
		return "", ErrInvalid
	}
	hash := "; h=sha256"
	if !algorithm.DNSHashAllowed("sha256", true) {
		hash = ""
	}
	return "v=DKIM1; k=" + keyType + hash + "; p=" + base64.StdEncoding.EncodeToString(public), nil
}

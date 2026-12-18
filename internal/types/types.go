package types

import "fmt"

// Mode selects one structurally isolated application implementation.
type Mode string

const (
	ModeOpenDKIM Mode = "opendkim"
	ModeDKIM2    Mode = "dkim2"
)

// ParseMode accepts only the exact public mode names.
func ParseMode(value string) (Mode, error) {
	mode := Mode(value)
	switch mode {
	case ModeOpenDKIM, ModeDKIM2:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported mode %q", value)
	}
}

// Valid reports whether the mode names a supported implementation.
func (m Mode) Valid() bool {
	_, err := ParseMode(string(m))
	return err == nil
}

type DKIMKeyType int

const (
	DKIMKeyTypeUnknown DKIMKeyType = iota
	DKIMKeyTypeRSA
	DKIMKeyTypeED25519
	DKIMKeyTypeBoth
	DKIMKeyTypeRevoked
	// DKIMKeyTypeAll selects RSA, Ed25519, and pure ML-DSA-44 in DKIM2 mode.
	DKIMKeyTypeAll
	DKIMKeyTypeNISTP384
	DKIMKeyTypeP384MLDSA44
	DKIMKeyTypeFour
)

func (t DKIMKeyType) String() string {
	switch t {
	case DKIMKeyTypeRSA:
		return "rsa"
	case DKIMKeyTypeED25519:
		return "ed25519"
	case DKIMKeyTypeBoth:
		return "both"
	case DKIMKeyTypeRevoked:
		return "revoked"
	case DKIMKeyTypeNISTP384:
		return "nistp384"
	case DKIMKeyTypeP384MLDSA44:
		return "nistp384+mldsa44"
	case DKIMKeyTypeFour:
		return "four"
	case DKIMKeyTypeAll:
		return "all"
	default:
		return "unknown"
	}
}

func ParseDKIMKeyType(s string) (DKIMKeyType, error) {
	switch s {
	case "rsa":
		return DKIMKeyTypeRSA, nil
	case "ed25519":
		return DKIMKeyTypeED25519, nil
	case "both":
		return DKIMKeyTypeBoth, nil
	case "revoked":
		return DKIMKeyTypeRevoked, nil
	case "nistp384":
		return DKIMKeyTypeNISTP384, nil
	case "nistp384+mldsa44":
		return DKIMKeyTypeP384MLDSA44, nil
	case "four":
		return DKIMKeyTypeFour, nil
	case "all":
		return DKIMKeyTypeAll, nil
	case "composite":
		// This selected the retired DKIM2 mldsa44-ed25519-sha512 algorithm
		// and is no longer accepted.
		return DKIMKeyTypeUnknown, fmt.Errorf("key type %q was removed with the retired mldsa44-ed25519-sha512 algorithm; "+
			"use all for RSA, Ed25519, and ML-DSA-44 in dkim2 mode, or both, rsa, or ed25519", s)
	default:
		return DKIMKeyTypeUnknown, fmt.Errorf("unsupported key type %q", s)
	}
}

// RequiresDKIM2 reports whether the key type selects an algorithm that only
// DKIM2 mode supports; legacy OpenDKIM cannot manage ML-DSA-44 keys.
func (t DKIMKeyType) RequiresDKIM2() bool {
	return t == DKIMKeyTypeAll || t == DKIMKeyTypeNISTP384 || t == DKIMKeyTypeP384MLDSA44 || t == DKIMKeyTypeFour
}

type DKIMActiveState int

const (
	DKIMDisabled DKIMActiveState = iota
	DKIMEnabled
)

type DKIMRevokeState int

const (
	RevokeDisabled DKIMRevokeState = iota
	RevokeEnabled
)

type Scheme struct {
	DKIM                 string
	DomainClass          string
	DomainRelatedObject  string
	DKIMKey              string
	DKIMKeyType          string
	DKIMIdentity         string
	DKIMSelector         string
	DKIMActive           string
	DKIMDomain           string
	AssociatedDomain     string
	DestinationIndicator string
	ServiceType          string
	CreateTimestamp      string
	ModifyTimestamp      string
}

func DefaultScheme() Scheme {
	return Scheme{
		DKIM:                 "DKIM",
		DomainClass:          "domain",
		DomainRelatedObject:  "domainRelatedObject",
		DKIMKey:              "DKIMKey",
		DKIMKeyType:          "DKIMKeyType",
		DKIMIdentity:         "DKIMIdentity",
		DKIMSelector:         "DKIMSelector",
		DKIMActive:           "DKIMActive",
		DKIMDomain:           "DKIMDomain",
		AssociatedDomain:     "associatedDomain",
		DestinationIndicator: "destinationIndicator",
		ServiceType:          "description",
		CreateTimestamp:      "createTimestamp",
		ModifyTimestamp:      "modifyTimestamp",
	}
}

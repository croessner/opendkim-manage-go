package dnsupdate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/croessner/opendkim-manage-go/internal/config"
	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
)

// RecordKind selects the content contract and RRset rules of one ExpectedTXT.
type RecordKind uint8

const (
	// RecordKindKey is a DKIM key record at <selector>._domainkey.<domain>. It
	// is validated by parseDKIMContent and matched under the single-answer rule.
	RecordKindKey RecordKind = iota
	// RecordKindDomainPolicy is the managed Draft-09 Section 3.8 Domain Policy
	// Record at _domainkey.<domain>. Its RRset is classified by filtering
	// DKIM1 candidates; TXT records that are not candidates are ignored.
	RecordKindDomainPolicy
)

const (
	// DomainPolicyStrictContent is the exact Domain Policy Record this tool
	// publishes and is the only DKIM1 record it may ever remove.
	DomainPolicyStrictContent = "v=DKIM1; f=strict"
	// domainPolicyOwnerPrefix is the leftmost label of every policy owner.
	domainPolicyOwnerPrefix = "_domainkey."
	// domainPolicyVersion is the exact v= value of a policy candidate.
	domainPolicyVersion = "DKIM1"
	// domainPolicyStrictFlag is the case-sensitive Section 3.8 strict flag.
	domainPolicyStrictFlag = "strict"
)

// DomainPolicyState is the closed classification of the TXT RRset at one
// Domain Policy Record owner. The zero value is treated as uncertain.
type DomainPolicyState uint8

const (
	// PolicyUncertain means the evidence cannot be classified safely.
	PolicyUncertain DomainPolicyState = iota + 1
	// PolicyAbsent means no TXT record at the owner begins with v=DKIM1.
	PolicyAbsent
	// PolicyStrictManaged means exactly one candidate exists and it is the managed record.
	PolicyStrictManaged
	// PolicyForeignStrict means exactly one candidate carries the strict flag but is not the managed record.
	PolicyForeignStrict
	// PolicyForeign means exactly one candidate exists without the strict flag or with invalid syntax.
	PolicyForeign
	// PolicyAmbiguous means more than one candidate exists (PERMERROR at verifiers).
	PolicyAmbiguous
)

// String returns only the closed state label and never observed TXT content.
func (s DomainPolicyState) String() string {
	switch s {
	case PolicyAbsent:
		return "absent"
	case PolicyStrictManaged:
		return "strict-managed"
	case PolicyForeignStrict:
		return "foreign-strict"
	case PolicyForeign:
		return "foreign"
	case PolicyAmbiguous:
		return "ambiguous"
	default:
		return "uncertain"
	}
}

// presence maps one policy classification into the closed key-presence
// vocabulary used by the generic presence observers.
func (s DomainPolicyState) presence(err error) (PresenceState, error) {
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return PresenceUncertain, err
		}
		return PresenceUncertain, ErrPresenceUncertain
	}
	switch s {
	case PolicyAbsent:
		return PresenceAbsent, nil
	case PolicyStrictManaged:
		return PresenceExact, nil
	case PolicyForeignStrict, PolicyForeign, PolicyAmbiguous:
		return PresenceConflict, ErrPresenceConflict
	default:
		return PresenceUncertain, ErrPresenceUncertain
	}
}

// DomainPolicyObservation is one classified TXT RRset at a policy owner. The
// observed records are retained verbatim, unexported, and never formatted, so
// that foreign TXT content can build an exact prerequisite but never be echoed.
type DomainPolicyObservation struct {
	State DomainPolicyState
	rrset []dns.TXT
	ttl   uint32
}

// String exposes only the closed state label.
func (o DomainPolicyObservation) String() string { return o.State.String() }

// GoString exposes only the closed state label.
func (o DomainPolicyObservation) GoString() string { return o.State.String() }

// MarshalText exposes only the closed state label.
func (o DomainPolicyObservation) MarshalText() ([]byte, error) { return []byte(o.State.String()), nil }

// MarshalJSON emits only the closed state label.
func (o DomainPolicyObservation) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		State string `json:"state"`
	}{State: o.State.String()})
}

// NewDomainPolicyExpectation returns the managed strict expectation for one
// canonical ASCII LDH domain at the absolute owner _domainkey.<domain>. The
// domain grammar is owned by dkim2model; U-labels and non-canonical input are
// rejected rather than mapped.
func NewDomainPolicyExpectation(domain string) (ExpectedTXT, error) {
	if dkim2model.ValidateCanonicalDNSName(domain) != nil {
		return ExpectedTXT{}, errors.New("invalid DKIM2 domain policy owner")
	}
	expected := ExpectedTXT{
		Owner:   domainPolicyOwnerPrefix + domain + ".",
		Content: DomainPolicyStrictContent,
		Kind:    RecordKindDomainPolicy,
	}
	if domain == "" || strings.HasSuffix(domain, ".") || !validDomainPolicyExpectation(expected) {
		return ExpectedTXT{}, errors.New("invalid DKIM2 domain policy owner")
	}
	return expected, nil
}

// validDomainPolicyExpectation requires the managed content at a canonical
// absolute _domainkey owner directly above a domain of at least one label.
func validDomainPolicyExpectation(expected ExpectedTXT) bool {
	if expected.Kind != RecordKindDomainPolicy || expected.Content != DomainPolicyStrictContent ||
		!eligibleUpdateZone(expected.Owner) || !strings.HasPrefix(expected.Owner, domainPolicyOwnerPrefix) {
		return false
	}
	domain := strings.TrimPrefix(expected.Owner, domainPolicyOwnerPrefix)
	return domain != "." && absoluteCanonicalName(domain) && !strings.HasPrefix(domain, "_")
}

// classifyDomainPolicyResponse classifies one direct TXT response at a policy
// owner. It shares the envelope and negative-evidence rules of every kind and
// fails closed on referrals, aliases, truncation, and inconsistent RRsets.
func classifyDomainPolicyResponse(response *dns.Msg, owner string, channel ProofChannel) (DomainPolicyObservation, error) {
	uncertain := DomainPolicyObservation{State: PolicyUncertain}
	if !validChannelTXTEnvelope(response, owner, channel) {
		return uncertain, ErrPresenceUncertain
	}
	if state, decided := channelNegativeEvidence(response, owner); decided {
		if state == PresenceAbsent {
			return DomainPolicyObservation{State: PolicyAbsent}, nil
		}
		return uncertain, ErrPresenceUncertain
	}
	if len(response.Ns) != 0 {
		return uncertain, ErrPresenceUncertain
	}
	observation := classifyDomainPolicyAnswer(response.Answer, owner)
	if observation.State == PolicyUncertain {
		return uncertain, ErrPresenceUncertain
	}
	return observation, nil
}

// classifyDomainPolicyAnswer copies a non-empty answer section that must be
// one consistent TXT RRset at the exact owner. Any other RR type, owner,
// class, or mixed TTL is uncertain.
func classifyDomainPolicyAnswer(answer []dns.RR, owner string) DomainPolicyObservation {
	uncertain := DomainPolicyObservation{State: PolicyUncertain}
	if len(answer) == 0 {
		return uncertain
	}
	rrset := make([]dns.TXT, 0, len(answer))
	var ttl uint32
	for index, rr := range answer {
		txt, ok := rr.(*dns.TXT)
		if !ok || txt.Hdr.Name != owner || txt.Hdr.Rrtype != dns.TypeTXT || txt.Hdr.Class != dns.ClassINET {
			return uncertain
		}
		if index == 0 {
			ttl = txt.Hdr.Ttl
		} else if txt.Hdr.Ttl != ttl {
			return uncertain
		}
		rrset = append(rrset, dns.TXT{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: append([]string(nil), txt.Txt...),
		})
	}
	return DomainPolicyObservation{State: classifyDomainPolicyRRset(rrset), rrset: rrset, ttl: ttl}
}

// classifyDomainPolicyRRset is the single owner of the Section 3.8 candidate
// filter. Records whose first tag-spec is not v=DKIM1 are ignored; one
// remaining candidate is classified by content; more than one is ambiguous.
func classifyDomainPolicyRRset(rrset []dns.TXT) DomainPolicyState {
	candidates := 0
	state := PolicyAbsent
	for _, txt := range rrset {
		payload, ok := decodeTXTPresentation(txt.Txt)
		if !ok {
			return PolicyUncertain
		}
		if !domainPolicyCandidate(payload) {
			continue
		}
		candidates++
		switch {
		case payload == DomainPolicyStrictContent:
			state = PolicyStrictManaged
		case domainPolicyStrictRecord(payload):
			state = PolicyForeignStrict
		default:
			state = PolicyForeign
		}
	}
	if candidates > 1 {
		return PolicyAmbiguous
	}
	return state
}

// managedDomainPolicyRecord returns the verbatim managed record of an RRset
// that classifies as PolicyStrictManaged.
func managedDomainPolicyRecord(rrset []dns.TXT) (dns.TXT, bool) {
	if classifyDomainPolicyRRset(rrset) != PolicyStrictManaged {
		return dns.TXT{}, false
	}
	for _, txt := range rrset {
		payload, ok := decodeTXTPresentation(txt.Txt)
		if ok && payload == DomainPolicyStrictContent {
			return txt, true
		}
	}
	return dns.TXT{}, false
}

// decodeTXTPresentation joins the character-strings of one TXT RR after
// reversing the presentation escapes applied when the record was unpacked
// (\X and \DDD), so classification sees the bytes verifiers see. A malformed
// escape fails closed.
func decodeTXTPresentation(chunks []string) (string, bool) {
	var builder strings.Builder
	for _, chunk := range chunks {
		for index := 0; index < len(chunk); index++ {
			character := chunk[index]
			if character != '\\' {
				builder.WriteByte(character)
				continue
			}
			if index+1 >= len(chunk) {
				return "", false
			}
			next := chunk[index+1]
			if next < '0' || next > '9' {
				builder.WriteByte(next)
				index++
				continue
			}
			if index+3 >= len(chunk) {
				return "", false
			}
			value := 0
			for _, digit := range []byte(chunk[index+1 : index+4]) {
				if digit < '0' || digit > '9' {
					return "", false
				}
				value = value*10 + int(digit-'0')
			}
			if value > 255 {
				return "", false
			}
			builder.WriteByte(byte(value))
			index += 3
		}
	}
	return builder.String(), true
}

// domainPolicyCandidate reports whether one TXT payload is a purported Domain
// Policy Record: its first tag-spec is v= with the exact value DKIM1, with WSP
// allowed around the tokens. Only the first tag-spec is inspected.
func domainPolicyCandidate(payload string) bool {
	index := skipPolicyWhitespace(payload, 0)
	if index >= len(payload) || payload[index] != 'v' {
		return false
	}
	index = skipPolicyWhitespace(payload, index+1)
	if index >= len(payload) || payload[index] != '=' {
		return false
	}
	start := skipPolicyWhitespace(payload, index+1)
	end := start
	for end < len(payload) && payload[end] != ';' {
		end++
	}
	for end > start && isPolicyWhitespace(payload[end-1]) {
		end--
	}
	return payload[start:end] == domainPolicyVersion
}

// domainPolicyStrictRecord reports whether a candidate is a valid tag-list
// whose f= flags contain the case-sensitive strict flag. Invalid tag-lists are
// never strict, so the caller treats them as foreign and fails closed.
func domainPolicyStrictRecord(payload string) bool {
	tags, ok := parsePolicyTagList(payload)
	if !ok || tags["v"] != domainPolicyVersion {
		return false
	}
	flags, present := tags["f"]
	if !present {
		return false
	}
	for flag := range strings.SplitSeq(flags, ":") {
		if strings.Trim(flag, " \t") == domainPolicyStrictFlag {
			return true
		}
	}
	return false
}

// parsePolicyTagList validates an RFC 6376 tag-list restricted to WSP and
// returns its tags. v= must be the first tag; duplicate tags are invalid.
func parsePolicyTagList(payload string) (map[string]string, bool) {
	specs := strings.Split(payload, ";")
	if len(specs) > 1 && strings.Trim(specs[len(specs)-1], " \t") == "" {
		specs = specs[:len(specs)-1]
	}
	tags := make(map[string]string, len(specs))
	for index, spec := range specs {
		name, value, found := strings.Cut(spec, "=")
		name = strings.Trim(name, " \t")
		value = strings.Trim(value, " \t")
		if !found || !validPolicyTagName(name) || !validPolicyTagValue(value) {
			return nil, false
		}
		if _, duplicate := tags[name]; duplicate || (index == 0 && name != "v") {
			return nil, false
		}
		tags[name] = value
	}
	return tags, true
}

// validPolicyTagName enforces tag-name = ALPHA *(ALPHA / DIGIT / "_").
func validPolicyTagName(name string) bool {
	if name == "" || !isPolicyAlpha(name[0]) {
		return false
	}
	for index := 1; index < len(name); index++ {
		character := name[index]
		if !isPolicyAlpha(character) && (character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

// validPolicyTagValue enforces VALCHAR runs separated only by WSP.
func validPolicyTagValue(value string) bool {
	for index := 0; index < len(value); index++ {
		character := value[index]
		if isPolicyWhitespace(character) {
			continue
		}
		if character < 0x21 || character > 0x7e || character == ';' {
			return false
		}
	}
	return true
}

// isPolicyAlpha reports whether one byte is an ASCII letter.
func isPolicyAlpha(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
}

// skipPolicyWhitespace advances over space and tab bytes from index.
func skipPolicyWhitespace(payload string, index int) int {
	for index < len(payload) && isPolicyWhitespace(payload[index]) {
		index++
	}
	return index
}

// isPolicyWhitespace reports whether one byte is WSP admitted around tag-list tokens.
func isPolicyWhitespace(character byte) bool { return character == ' ' || character == '\t' }

// classifyDomainPolicyProof maps one candidate-aware readback into the proof
// vocabulary: only the managed record is exact; absence keeps polling; every
// foreign, ambiguous, or uncertain answer stops the proof.
func classifyDomainPolicyProof(response *dns.Msg, expected ExpectedTXT, channel ProofChannel) (ProofState, error) {
	if !validDomainPolicyExpectation(expected) {
		return 0, errors.New("invalid DKIM2 DNS expectation")
	}
	observation, err := classifyDomainPolicyResponse(response, expected.Owner, channel)
	if err != nil {
		return 0, errors.New("DKIM2 domain policy DNS response is uncertain")
	}
	switch observation.State {
	case PolicyStrictManaged:
		return ProofExact, nil
	case PolicyAbsent:
		return ProofAbsent, nil
	default:
		return 0, errors.New("DKIM2 domain policy DNS answer conflicts with the managed record")
	}
}

// ObserveDomainPolicy performs one bounded read of a policy owner through the
// selected channel and returns its full closed classification.
func (c *PresenceClient) ObserveDomainPolicy(ctx context.Context, expected ExpectedTXT, channel ProofChannel) (DomainPolicyObservation, error) {
	if c == nil {
		return DomainPolicyObservation{State: PolicyUncertain}, ErrPresenceUncertain
	}
	address := c.primary
	if channel == ProofRecursive {
		address = c.recursive
	}
	return observeDomainPolicyChannel(ctx, expected, channel, address, c.queryTimeout, c.exchange)
}

// observeDomainPolicyChannel performs one bounded direct TCP read of a policy
// owner and classifies it with the single candidate-aware classifier.
func observeDomainPolicyChannel(ctx context.Context, expected ExpectedTXT, channel ProofChannel, address string, timeout time.Duration, exchange dnsExchange) (DomainPolicyObservation, error) {
	uncertain := DomainPolicyObservation{State: PolicyUncertain}
	if ctx == nil || !validDomainPolicyExpectation(expected) {
		return uncertain, ErrPresenceUncertain
	}
	response, err := exchangeChannelTXT(ctx, expected.Owner, channel, address, timeout, exchange)
	if err != nil {
		return uncertain, err
	}
	return classifyDomainPolicyResponse(response, expected.Owner, channel)
}

// buildDomainPolicyPublishMessage adds exactly the managed record under a
// value-dependent prerequisite equal to the observed TXT RRset, copied
// verbatim, or under "RRset does not exist" when no TXT exists. The added RR
// reuses the observed RRset TTL so preserved foreign records keep their TTL.
func buildDomainPolicyPublishMessage(zone string, expected ExpectedTXT, observed DomainPolicyObservation, defaultTTL int) (*dns.Msg, error) {
	if validateZoneOwner(zone, expected) != nil || expected.Kind != RecordKindDomainPolicy ||
		observed.State != PolicyAbsent || classifyDomainPolicyRRset(observed.rrset) != PolicyAbsent {
		return nil, errors.New("invalid DKIM2 domain policy publication request")
	}
	ttl := observed.ttl
	if len(observed.rrset) == 0 {
		if defaultTTL <= 0 {
			return nil, errors.New("invalid DKIM2 domain policy publication request")
		}
		ttl = uint32(defaultTTL)
	}
	message := new(dns.Msg)
	message.SetUpdate(zone)
	if err := addDomainPolicyPrerequisite(message, expected.Owner, observed.rrset); err != nil {
		return nil, err
	}
	message.Insert([]dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: expected.Owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
		Txt: []string{DomainPolicyStrictContent},
	}})
	return message, nil
}

// buildDomainPolicyWithdrawMessage deletes only the observed managed record
// (delete-RR-from-RRset with its verbatim character-strings) under a
// value-dependent prerequisite equal to the whole observed TXT RRset.
func buildDomainPolicyWithdrawMessage(zone string, expected ExpectedTXT, observed DomainPolicyObservation) (*dns.Msg, error) {
	if validateZoneOwner(zone, expected) != nil || expected.Kind != RecordKindDomainPolicy ||
		observed.State != PolicyStrictManaged {
		return nil, errors.New("invalid DKIM2 domain policy withdrawal request")
	}
	managed, ok := managedDomainPolicyRecord(observed.rrset)
	if !ok {
		return nil, errors.New("invalid DKIM2 domain policy withdrawal request")
	}
	message := new(dns.Msg)
	message.SetUpdate(zone)
	if err := addDomainPolicyPrerequisite(message, expected.Owner, observed.rrset); err != nil {
		return nil, err
	}
	message.Remove([]dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: expected.Owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: append([]string(nil), managed.Txt...),
	}})
	return message, nil
}

// addDomainPolicyPrerequisite adds the RFC 2136 Section 2.4.2 value-dependent
// prerequisite with every observed RR copied verbatim, or the Section 2.4.4
// "RRset does not exist" prerequisite for an empty observation.
func addDomainPolicyPrerequisite(message *dns.Msg, owner string, rrset []dns.TXT) error {
	if len(rrset) == 0 {
		message.RRsetNotUsed([]dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT}}})
		return nil
	}
	prerequisite := make([]dns.RR, 0, len(rrset))
	for _, txt := range rrset {
		if txt.Hdr.Name != owner {
			return errors.New("invalid DKIM2 domain policy prerequisite")
		}
		prerequisite = append(prerequisite, &dns.TXT{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
			Txt: append([]string(nil), txt.Txt...),
		})
	}
	message.Used(prerequisite)
	return nil
}

// DomainPolicyPublisher owns guarded publication and withdrawal of the managed
// Domain Policy Record. It never writes without a fresh classification, never
// retries a write, and loads TSIG material only for the single write.
type DomainPolicyPublisher struct {
	primary       string
	ttl           int
	queryTimeout  time.Duration
	tsigName      string
	tsigFile      string
	tsigAlgorithm string
	exchange      dnsExchange
	loadTSIG      func(string) ([]byte, error)
	soaLookup     func(context.Context, string) (bool, error)
}

const domainPolicyPublisherRedacted = "<redacted DKIM2 DNS domain policy publisher>"

// String prevents generic formatting from exposing endpoints or TSIG metadata.
func (*DomainPolicyPublisher) String() string { return domainPolicyPublisherRedacted }

// GoString prevents Go-syntax formatting from exposing endpoints or TSIG metadata.
func (*DomainPolicyPublisher) GoString() string { return domainPolicyPublisherRedacted }

// MarshalText prevents text encoders from exposing endpoints or TSIG metadata.
func (*DomainPolicyPublisher) MarshalText() ([]byte, error) {
	return []byte(domainPolicyPublisherRedacted), nil
}

// MarshalJSON emits no endpoints or TSIG metadata.
func (*DomainPolicyPublisher) MarshalJSON() ([]byte, error) { return json.Marshal(struct{}{}) }

// NewDomainPolicyPublisher validates the authenticated update configuration
// without opening the TSIG key file.
func NewDomainPolicyPublisher(cfg *config.Config) (*DomainPolicyPublisher, error) {
	if cfg == nil || strings.TrimSpace(cfg.DNS.PrimaryNameserver) == "" || cfg.DNS.TTL <= 0 ||
		cfg.DKIM2.DNSQueryTimeoutSeconds < 1 ||
		strings.TrimSpace(cfg.DNS.TSIGKeyName) == "" || strings.TrimSpace(cfg.DNS.TSIGKeyFile) == "" {
		return nil, errors.New("invalid DKIM2 domain policy DNS configuration")
	}
	p := &DomainPolicyPublisher{
		primary: cfg.DNS.PrimaryNameserver, ttl: cfg.DNS.TTL,
		queryTimeout: time.Duration(cfg.DKIM2.DNSQueryTimeoutSeconds) * time.Second,
		tsigName:     dns.Fqdn(cfg.DNS.TSIGKeyName), tsigFile: cfg.DNS.TSIGKeyFile,
		tsigAlgorithm: cfg.DNSAlgorithmFQDN(), exchange: exchangeDNS, loadTSIG: readTSIGBytes,
	}
	p.soaLookup = func(ctx context.Context, candidate string) (bool, error) {
		return queryAuthoritativeSOA(ctx, candidate, p.primary, p.queryTimeout, p.exchange)
	}
	return p, nil
}

// ResolveUpdateZone resolves the update zone starting at the policy owner
// itself, so a delegated _domainkey zone is updated at its own apex, and
// proves the resolved zone still encloses the owner.
func (p *DomainPolicyPublisher) ResolveUpdateZone(ctx context.Context, expected ExpectedTXT) (string, error) {
	if p == nil || !validDomainPolicyExpectation(expected) {
		return "", ErrPublishUncertain
	}
	zone, err := resolveAuthoritativeUpdateZone(ctx, expected.Owner, p.soaLookup)
	if err != nil {
		return "", err
	}
	if ValidateResolvedUpdateZone(expected.Owner, zone, expected) != nil {
		return "", ErrPublishUncertain
	}
	return zone, nil
}

// Observe performs one bounded authoritative read of the policy owner.
func (p *DomainPolicyPublisher) Observe(ctx context.Context, expected ExpectedTXT) (DomainPolicyObservation, error) {
	if p == nil {
		return DomainPolicyObservation{State: PolicyUncertain}, ErrPresenceUncertain
	}
	return observeDomainPolicyChannel(ctx, expected, ProofAuthoritative, p.primary, p.queryTimeout, p.exchange)
}

// Publish adds the managed record when the observation proves that no DKIM1
// candidate exists, then classifies one fresh authoritative readback. An
// already managed record is reported without TSIG access or a write.
func (p *DomainPolicyPublisher) Publish(ctx context.Context, zone string, expected ExpectedTXT, observed DomainPolicyObservation) (PublishResult, error) {
	if p == nil || validateZoneOwner(zone, expected) != nil || expected.Kind != RecordKindDomainPolicy {
		return 0, ErrPublishUncertain
	}
	switch observed.State {
	case PolicyStrictManaged:
		return PublishAlreadyPresent, nil
	case PolicyAbsent:
	case PolicyForeignStrict, PolicyForeign, PolicyAmbiguous:
		return 0, ErrPublishConflict
	default:
		return 0, ErrPublishUncertain
	}
	message, err := buildDomainPolicyPublishMessage(zone, expected, observed, p.ttl)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	outcome, err := p.writer().send(ctx, message)
	if err != nil {
		return 0, err
	}
	authenticatedSuccess := outcome.exchangeErr == nil && validateRotationUpdateResponse(outcome.response, message) == nil
	readback, readErr := p.Observe(ctx, expected)
	state, mappedErr := readback.State.proof(readErr)
	return classifyWriteReadback(state, mappedErr, authenticatedSuccess)
}

// Withdraw deletes only the managed record when the observation proves it is
// the single candidate, then classifies one fresh authoritative readback.
// Absence is reported without TSIG access; foreign candidates are never removed.
func (p *DomainPolicyPublisher) Withdraw(ctx context.Context, zone string, expected ExpectedTXT, observed DomainPolicyObservation) (DeleteResult, error) {
	if p == nil || validateZoneOwner(zone, expected) != nil || expected.Kind != RecordKindDomainPolicy {
		return 0, ErrDeleteUncertain
	}
	switch observed.State {
	case PolicyAbsent:
		return DeleteAlreadyAbsent, nil
	case PolicyStrictManaged:
	case PolicyForeignStrict, PolicyForeign, PolicyAmbiguous:
		return 0, ErrDeleteConflict
	default:
		return 0, ErrDeleteUncertain
	}
	message, err := buildDomainPolicyWithdrawMessage(zone, expected, observed)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	outcome, err := p.writer().send(ctx, message)
	if err != nil {
		return 0, err
	}
	authenticatedResponse := outcome.exchangeErr == nil && validateRotationUpdateAuthentication(outcome.response, message) == nil
	lostResponse := outcome.response == nil
	readback, readErr := p.Observe(ctx, expected)
	state, mappedErr := readback.State.presence(readErr)
	return classifyDeleteReadback(state, mappedErr, authenticatedResponse, lostResponse)
}

// writer returns the TSIG write path bound to this publisher's configuration.
func (p *DomainPolicyPublisher) writer() tsigWriter {
	return tsigWriter{
		primary: p.primary, keyName: p.tsigName, keyFile: p.tsigFile, algorithm: p.tsigAlgorithm,
		timeout: p.queryTimeout, loadTSIG: p.loadTSIG, exchange: p.exchange,
	}
}

// proof maps one policy readback into the create-readback vocabulary shared
// with key publication.
func (s DomainPolicyState) proof(err error) (ProofState, error) {
	if err != nil {
		return 0, ErrPublishUncertain
	}
	switch s {
	case PolicyStrictManaged:
		return ProofExact, nil
	case PolicyAbsent:
		return ProofAbsent, nil
	case PolicyForeignStrict, PolicyForeign, PolicyAmbiguous:
		return 0, ErrPublishConflict
	default:
		return 0, ErrPublishUncertain
	}
}

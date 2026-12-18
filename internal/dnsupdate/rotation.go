package dnsupdate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/croessner/opendkim-manage-go/internal/config"
	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
)

// ExpectedTXT identifies one absolute DKIM TXT owner, its preferred canonical
// content, and the record kind whose validation and RRset rules apply. The
// zero Kind is RecordKindKey, so key-record expectations keep their contract.
type ExpectedTXT struct {
	Owner   string
	Content string
	Kind    RecordKind
}

const expectedTXTRedacted = "<redacted DKIM2 DNS expectation>"

// String prevents generic formatting from exposing DNS owners or public-key bytes.
func (ExpectedTXT) String() string { return expectedTXTRedacted }

// GoString prevents Go-syntax formatting from exposing DNS owners or public-key bytes.
func (ExpectedTXT) GoString() string { return expectedTXTRedacted }

// MarshalText prevents text encoders from exposing DNS owners or public-key bytes.
func (ExpectedTXT) MarshalText() ([]byte, error) { return []byte(expectedTXTRedacted), nil }

// MarshalJSON emits no DNS identity or public-key material.
func (ExpectedTXT) MarshalJSON() ([]byte, error) { return json.Marshal(struct{}{}) }

// ProofChannel identifies one explicit direct DNS evidence path.
type ProofChannel uint8

const (
	ProofAuthoritative ProofChannel = iota + 1
	ProofRecursive
)

// ProofState is a closed key-equivalent classification of one direct DNS readback.
type ProofState uint8

const (
	ProofAbsent ProofState = iota + 1
	ProofExact
)

// PublishResult reports whether this call created the RRset or resumed an exact one.
type PublishResult uint8

const (
	PublishCreated PublishResult = iota + 1
	PublishAlreadyPresent
	PublishResumable
)

var (
	// ErrPublishResumable requires a later explicit invocation after proven absence.
	ErrPublishResumable = errors.New("DKIM2 DNS publication is explicitly resumable")
	// ErrPublishConflict identifies authoritative content that cannot be overwritten.
	ErrPublishConflict = errors.New("DKIM2 DNS publication conflicts with authoritative state")
	// ErrPublishUncertain identifies an outcome that lacks authoritative classification.
	ErrPublishUncertain = errors.New("DKIM2 DNS publication outcome is uncertain")
)

type dnsExchange func(context.Context, *dns.Client, *dns.Msg, string) (*dns.Msg, error)

// ProofClient performs bounded TCP proof against explicit authoritative and recursive endpoints.
type ProofClient struct {
	primary      string
	recursive    string
	queryTimeout time.Duration
	pollInterval time.Duration
	runTimeout   time.Duration
	maxAttempts  int
	exchange     dnsExchange
	wait         func(context.Context, time.Duration) error
}

const proofClientRedacted = "<redacted DKIM2 DNS proof client>"

// String prevents generic formatting from exposing configured DNS endpoints.
func (*ProofClient) String() string { return proofClientRedacted }

// GoString prevents Go-syntax formatting from exposing configured DNS endpoints.
func (*ProofClient) GoString() string { return proofClientRedacted }

// MarshalText prevents text encoders from exposing configured DNS endpoints.
func (*ProofClient) MarshalText() ([]byte, error) { return []byte(proofClientRedacted), nil }

// MarshalJSON emits no configured DNS endpoints.
func (*ProofClient) MarshalJSON() ([]byte, error) { return json.Marshal(struct{}{}) }

// NewProofClient validates and captures the closed DKIM2 proof-channel configuration.
func NewProofClient(cfg *config.Config) (*ProofClient, error) {
	if cfg == nil || cfg.DNS.PrimaryNameserver == "" || cfg.DNS.RecursiveNameserver == "" ||
		cfg.DNS.PrimaryNameserver == cfg.DNS.RecursiveNameserver || cfg.DKIM2.DNSQueryTimeoutSeconds < 1 ||
		cfg.DKIM2.ProofPollIntervalSeconds < 1 || cfg.DKIM2.ProofMaxAttempts < 1 {
		return nil, errors.New("invalid DKIM2 DNS proof configuration")
	}
	return &ProofClient{
		primary: cfg.DNS.PrimaryNameserver, recursive: cfg.DNS.RecursiveNameserver,
		queryTimeout: time.Duration(cfg.DKIM2.DNSQueryTimeoutSeconds) * time.Second,
		pollInterval: time.Duration(cfg.DKIM2.ProofPollIntervalSeconds) * time.Second,
		runTimeout:   time.Duration(cfg.DKIM2.RunTimeoutSeconds) * time.Second,
		maxAttempts:  cfg.DKIM2.ProofMaxAttempts,
		exchange:     exchangeDNS,
		wait:         waitContext,
	}, nil
}

// ProveAll proves each credential through the authoritative channel before its recursive channel.
func (c *ProofClient) ProveAll(ctx context.Context, records []ExpectedTXT) error {
	return c.prove(ctx, records, true)
}

// ProveAllOnce fails on the first missing record after prepublication.
// A later positive answer cannot prove the original waiting interval.
func (c *ProofClient) ProveAllOnce(ctx context.Context, records []ExpectedTXT) error {
	return c.prove(ctx, records, false)
}

// prove keeps the full batch deadline independent of per-channel retry policy.
func (c *ProofClient) prove(ctx context.Context, records []ExpectedTXT, allowPolling bool) error {
	if c == nil || len(records) == 0 {
		return errors.New("DKIM2 DNS proof requires at least one credential")
	}
	attempts := c.maxAttempts
	if !allowPolling {
		attempts = 1
	}
	bound := c.pollInterval * time.Duration(c.maxAttempts)
	if c.runTimeout > 0 && c.runTimeout < bound {
		bound = c.runTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	for _, record := range records {
		if err := validateExpectedTXT(record); err != nil {
			return err
		}
		if err := c.poll(runCtx, record, ProofAuthoritative, attempts); err != nil {
			return err
		}
		if err := c.poll(runCtx, record, ProofRecursive, attempts); err != nil {
			return err
		}
	}
	return nil
}

// poll retries pending answers only within this proof phase's attempt budget.
func (c *ProofClient) poll(ctx context.Context, expected ExpectedTXT, channel ProofChannel, attempts int) error {
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		state, err := c.lookup(ctx, expected, channel)
		if err != nil {
			return err
		}
		if state == ProofExact {
			return nil
		}
		if attempt+1 < attempts {
			if err := c.wait(ctx, c.pollInterval); err != nil {
				return err
			}
		}
	}
	return errors.New("DKIM2 DNS proof remained pending within configured bounds")
}

func (c *ProofClient) lookup(ctx context.Context, expected ExpectedTXT, channel ProofChannel) (ProofState, error) {
	address := c.primary
	recursionDesired := false
	if channel == ProofRecursive {
		address = c.recursive
		recursionDesired = true
	}
	query := new(dns.Msg)
	query.SetQuestion(expected.Owner, dns.TypeTXT)
	query.RecursionDesired = recursionDesired
	queryCtx, cancel := context.WithTimeout(ctx, c.queryTimeout)
	defer cancel()
	response, err := c.exchange(queryCtx, &dns.Client{Net: "tcp", Timeout: c.queryTimeout}, query, address)
	if err != nil {
		return 0, errors.New("DKIM2 DNS proof exchange failed")
	}
	if response != nil && response.Id != query.Id {
		return 0, errors.New("DKIM2 DNS proof response does not match the query")
	}
	return classifyProofResponse(response, expected, channel)
}

// RotationPublisher owns collision-safe create-if-absent DNS publication.
type RotationPublisher struct {
	primary       string
	ttl           int
	queryTimeout  time.Duration
	tsigName      string
	tsigFile      string
	tsigAlgorithm string
	exchange      dnsExchange
	loadTSIG      func(string) ([]byte, error)
	lookup        func(context.Context, ExpectedTXT) (ProofState, error)
	soaLookup     func(context.Context, string) (bool, error)
}

const rotationPublisherRedacted = "<redacted DKIM2 DNS rotation publisher>"

// String prevents generic formatting from exposing endpoints or TSIG metadata.
func (*RotationPublisher) String() string { return rotationPublisherRedacted }

// GoString prevents Go-syntax formatting from exposing endpoints or TSIG metadata.
func (*RotationPublisher) GoString() string { return rotationPublisherRedacted }

// MarshalText prevents text encoders from exposing endpoints or TSIG metadata.
func (*RotationPublisher) MarshalText() ([]byte, error) {
	return []byte(rotationPublisherRedacted), nil
}

// MarshalJSON emits no endpoints or TSIG metadata.
func (*RotationPublisher) MarshalJSON() ([]byte, error) { return json.Marshal(struct{}{}) }

// NewRotationPublisher constructs a publisher without opening the TSIG key file.
func NewRotationPublisher(cfg *config.Config) (*RotationPublisher, error) {
	if cfg == nil || cfg.DNS.PrimaryNameserver == "" || cfg.DNS.TTL <= 0 ||
		cfg.DKIM2.DNSQueryTimeoutSeconds < 1 ||
		strings.TrimSpace(cfg.DNS.TSIGKeyName) == "" || strings.TrimSpace(cfg.DNS.TSIGKeyFile) == "" {
		return nil, errors.New("invalid DKIM2 DNS publication configuration")
	}
	p := &RotationPublisher{
		primary: cfg.DNS.PrimaryNameserver, ttl: cfg.DNS.TTL,
		queryTimeout: time.Duration(cfg.DKIM2.DNSQueryTimeoutSeconds) * time.Second,
		tsigName:     dns.Fqdn(cfg.DNS.TSIGKeyName), tsigFile: cfg.DNS.TSIGKeyFile,
		tsigAlgorithm: cfg.DNSAlgorithmFQDN(), exchange: exchangeDNS, loadTSIG: readTSIGBytes,
	}
	p.lookup = func(ctx context.Context, expected ExpectedTXT) (ProofState, error) {
		query := new(dns.Msg)
		query.SetQuestion(expected.Owner, dns.TypeTXT)
		query.RecursionDesired = false
		queryCtx, cancel := context.WithTimeout(ctx, p.queryTimeout)
		defer cancel()
		response, err := p.exchange(queryCtx, &dns.Client{Net: "tcp", Timeout: p.queryTimeout}, query, p.primary)
		if err != nil {
			return 0, fmt.Errorf("%w: authoritative readback failed", ErrPublishUncertain)
		}
		if response != nil && response.Id != query.Id {
			return 0, fmt.Errorf("%w: authoritative readback does not match the query", ErrPublishUncertain)
		}
		return classifyPresenceResponse(response, expected)
	}
	p.soaLookup = p.lookupAuthoritativeSOA
	return p, nil
}

// ResolveUpdateZone selects the exact authoritative SOA-bearing zone for one
// canonical signing domain without loading TSIG material or sending an update.
func (p *RotationPublisher) ResolveUpdateZone(ctx context.Context, logicalZone string) (string, error) {
	if p == nil {
		return "", ErrPublishUncertain
	}
	return resolveAuthoritativeUpdateZone(ctx, logicalZone, p.soaLookup)
}

// resolveAuthoritativeUpdateZone walks from the logical zone towards the root
// and returns the first SOA-bearing zone that still encloses the logical zone.
// It is the single owner of strict update-zone selection for every record kind.
func resolveAuthoritativeUpdateZone(ctx context.Context, logicalZone string, soaLookup func(context.Context, string) (bool, error)) (string, error) {
	if ctx == nil || soaLookup == nil || !eligibleUpdateZone(logicalZone) {
		return "", ErrPublishUncertain
	}
	resolved, _, err := resolveUpdateTargetWithLookup(ctx, logicalZone, "", soaLookup)
	if err != nil {
		return "", fmt.Errorf("%w: authoritative update zone unavailable", ErrPublishUncertain)
	}
	resolved = dns.Fqdn(resolved)
	if !eligibleUpdateZone(resolved) || !dns.IsSubDomain(resolved, logicalZone) {
		return "", ErrPublishUncertain
	}
	return resolved, nil
}

// lookupAuthoritativeSOA asks the configured primary whether one candidate is a zone apex.
func (p *RotationPublisher) lookupAuthoritativeSOA(ctx context.Context, candidate string) (bool, error) {
	if p == nil {
		return false, ErrPublishUncertain
	}
	return queryAuthoritativeSOA(ctx, candidate, p.primary, p.queryTimeout, p.exchange)
}

// queryAuthoritativeSOA performs one bounded non-recursive TCP SOA query and
// classifies it strictly; referrals and non-authoritative answers fail closed.
func queryAuthoritativeSOA(ctx context.Context, candidate, primary string, timeout time.Duration, exchange dnsExchange) (bool, error) {
	if ctx == nil || exchange == nil || timeout < time.Second {
		return false, ErrPublishUncertain
	}
	owner := dns.Fqdn(candidate)
	if !absoluteCanonicalName(owner) {
		return false, ErrPublishUncertain
	}
	query := new(dns.Msg)
	query.SetQuestion(owner, dns.TypeSOA)
	query.RecursionDesired = false
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	response, err := exchange(queryCtx, &dns.Client{Net: "tcp", Timeout: timeout}, query, primary)
	if err != nil {
		return false, fmt.Errorf("%w: authoritative SOA exchange failed", ErrPublishUncertain)
	}
	return classifyAuthoritativeSOAResponse(response, query)
}

func classifyAuthoritativeSOAResponse(response, query *dns.Msg) (bool, error) {
	if query == nil || len(query.Question) != 1 || query.Question[0].Qtype != dns.TypeSOA ||
		query.Question[0].Qclass != dns.ClassINET || !absoluteCanonicalName(query.Question[0].Name) ||
		response == nil || !response.Response || response.Id != query.Id || response.Opcode != dns.OpcodeQuery ||
		response.Truncated || !response.Authoritative || len(response.Question) != 1 ||
		response.Question[0] != query.Question[0] ||
		(response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError) {
		return false, ErrPublishUncertain
	}
	owner := query.Question[0].Name
	if len(response.Answer) == 1 {
		soa, ok := response.Answer[0].(*dns.SOA)
		if response.Rcode != dns.RcodeSuccess || !ok || soa.Hdr.Name != owner ||
			soa.Hdr.Rrtype != dns.TypeSOA || soa.Hdr.Class != dns.ClassINET || len(response.Ns) != 0 {
			return false, ErrPublishUncertain
		}
		return true, nil
	}
	if len(response.Answer) != 0 || len(response.Ns) != 1 {
		return false, ErrPublishUncertain
	}
	soa, ok := response.Ns[0].(*dns.SOA)
	if !ok || soa.Hdr.Rrtype != dns.TypeSOA || soa.Hdr.Class != dns.ClassINET ||
		!absoluteCanonicalName(soa.Hdr.Name) || soa.Hdr.Name == owner || !dns.IsSubDomain(soa.Hdr.Name, owner) {
		return false, ErrPublishUncertain
	}
	return false, nil
}

// PublishIfAbsent proves current state, then creates one TXT RRset under NXRRSET.
func (p *RotationPublisher) PublishIfAbsent(ctx context.Context, zone string, expected ExpectedTXT) (PublishResult, error) {
	if p == nil || p.lookup == nil {
		return 0, errors.New("DKIM2 DNS publisher is unavailable")
	}
	if expected.Kind != RecordKindKey {
		return 0, errors.New("invalid absolute DKIM2 DNS zone or owner")
	}
	if err := validateZoneOwner(zone, expected); err != nil {
		return 0, err
	}
	state, err := p.lookup(ctx, expected)
	if err != nil {
		return 0, err
	}
	if state == ProofExact {
		return PublishAlreadyPresent, nil
	}
	msg, err := buildCreateIfAbsentMessage(zone, expected.Owner, expected.Content, p.ttl)
	if err != nil {
		return 0, err
	}
	writer := tsigWriter{
		primary: p.primary, keyName: p.tsigName, keyFile: p.tsigFile, algorithm: p.tsigAlgorithm,
		timeout: p.queryTimeout, loadTSIG: p.loadTSIG, exchange: p.exchange,
	}
	outcome, err := writer.send(ctx, msg)
	if err != nil {
		return 0, err
	}
	authenticatedSuccess := outcome.exchangeErr == nil && validateRotationUpdateResponse(outcome.response, msg) == nil
	return p.reconcileWrite(ctx, expected, authenticatedSuccess)
}

// tsigWriter carries the non-secret metadata of one TSIG-authenticated TCP
// DNS UPDATE path. The secret is loaded only inside send.
type tsigWriter struct {
	primary   string
	keyName   string
	keyFile   string
	algorithm string
	timeout   time.Duration
	loadTSIG  func(string) ([]byte, error)
	exchange  dnsExchange
}

// tsigExchangeOutcome is the raw result of one signed exchange, kept for
// reconciliation by a fresh authoritative readback.
type tsigExchangeOutcome struct {
	response    *dns.Msg
	exchangeErr error
}

// send loads the TSIG secret for exactly one write, signs the message, sends
// it once over TCP, and clears every secret copy it controls before returning.
// A returned error means the TSIG setup failed and nothing was sent.
func (w tsigWriter) send(ctx context.Context, message *dns.Msg) (tsigExchangeOutcome, error) {
	if w.loadTSIG == nil || w.exchange == nil || message == nil {
		return tsigExchangeOutcome{}, errors.New("complete TSIG configuration is required")
	}
	secret, err := w.loadTSIG(w.keyFile)
	if err != nil {
		return tsigExchangeOutcome{}, errors.New("load TSIG credential failed")
	}
	defer clear(secret)
	if len(secret) == 0 || w.keyName == "." {
		return tsigExchangeOutcome{}, errors.New("complete TSIG configuration is required")
	}
	secretText := string(secret)
	defer func() { secretText = "" }()
	message.SetTsig(w.keyName, w.algorithm, 300, time.Now().Unix())
	client := &dns.Client{Net: "tcp", Timeout: w.timeout, TsigSecret: map[string]string{w.keyName: secretText}}
	writeCtx, cancel := context.WithTimeout(ctx, w.timeout)
	response, exchangeErr := w.exchange(writeCtx, client, message, w.primary)
	cancel()
	client.TsigSecret[w.keyName] = ""
	client.TsigSecret = nil
	return tsigExchangeOutcome{response: response, exchangeErr: exchangeErr}, nil
}

// reconcileWrite performs one fresh authoritative readback and never retries a write.
func (p *RotationPublisher) reconcileWrite(ctx context.Context, expected ExpectedTXT, authenticatedSuccess bool) (PublishResult, error) {
	state, err := p.lookup(ctx, expected)
	return classifyWriteReadback(state, err, authenticatedSuccess)
}

// classifyWriteReadback maps one fresh authoritative readback after a
// create-style write into the closed publication result. It is shared by every
// record kind so that a lost or rejected write is never retried.
func classifyWriteReadback(state ProofState, err error, authenticatedSuccess bool) (PublishResult, error) {
	if err != nil {
		if errors.Is(err, ErrPublishConflict) {
			return 0, ErrPublishConflict
		}
		return 0, ErrPublishUncertain
	}
	switch state {
	case ProofExact:
		if authenticatedSuccess {
			return PublishCreated, nil
		}
		return PublishAlreadyPresent, nil
	case ProofAbsent:
		return PublishResumable, ErrPublishResumable
	default:
		return 0, ErrPublishConflict
	}
}

func buildCreateIfAbsentMessage(zone, owner, content string, ttl int) (*dns.Msg, error) {
	expected := ExpectedTXT{Owner: owner, Content: content}
	if err := validateZoneOwner(zone, expected); err != nil || ttl <= 0 {
		return nil, errors.New("invalid DKIM2 DNS create-if-absent request")
	}
	rr := &dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: uint32(ttl)}, Txt: txtChunks(content)}
	msg := new(dns.Msg)
	msg.SetUpdate(zone)
	msg.RRsetNotUsed([]dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT}}})
	msg.Insert([]dns.RR{rr})
	return msg, nil
}

// classifyProofResponse classifies one direct proof readback. Key records keep
// the single-answer equivalence rule; the Domain Policy kind delegates to the
// one candidate-aware classifier so that ignored TXT records never block proof.
func classifyProofResponse(response *dns.Msg, expected ExpectedTXT, channel ProofChannel) (ProofState, error) {
	if expected.Kind == RecordKindDomainPolicy {
		return classifyDomainPolicyProof(response, expected, channel)
	}
	if response == nil || !response.Response || response.Truncated || response.Rcode != dns.RcodeSuccess || len(response.Question) != 1 ||
		response.Question[0].Name != expected.Owner || response.Question[0].Qtype != dns.TypeTXT ||
		response.Question[0].Qclass != dns.ClassINET {
		return 0, errors.New("DKIM2 DNS response is invalid")
	}
	if channel == ProofAuthoritative && !response.Authoritative {
		return 0, errors.New("DKIM2 authoritative DNS proof lacks authority")
	}
	if channel == ProofRecursive && (!response.RecursionAvailable || response.Authoritative) {
		return 0, errors.New("DKIM2 recursive DNS proof is not recursive evidence")
	}
	for _, authority := range response.Ns {
		if authority.Header().Rrtype != dns.TypeSOA {
			return 0, errors.New("DKIM2 DNS referral is forbidden")
		}
	}
	if len(response.Answer) == 0 {
		return ProofAbsent, nil
	}
	if len(response.Answer) != 1 {
		return 0, errors.New("DKIM2 DNS RRset is ambiguous")
	}
	txt, ok := response.Answer[0].(*dns.TXT)
	if !ok || txt.Hdr.Name != expected.Owner || txt.Hdr.Class != dns.ClassINET {
		return 0, errors.New("DKIM2 DNS answer is conflicting")
	}
	content := strings.Join(txt.Txt, "")
	if !matchingDKIMContent(expected.Content, content) {
		return 0, errors.New("DKIM2 DNS answer does not match the staged credential")
	}
	return ProofExact, nil
}

// classifyPresenceResponse permits authoritative NXDOMAIN only for the
// publication pre-read; activation proof remains positive and exact-only.
func classifyPresenceResponse(response *dns.Msg, expected ExpectedTXT) (ProofState, error) {
	if response == nil || !response.Response || response.Truncated || len(response.Question) != 1 {
		return 0, fmt.Errorf("%w: invalid authoritative presence response", ErrPublishUncertain)
	}
	if response.Question[0].Name != expected.Owner || response.Question[0].Qtype != dns.TypeTXT ||
		response.Question[0].Qclass != dns.ClassINET {
		return 0, fmt.Errorf("%w: authoritative presence question differs", ErrPublishUncertain)
	}
	if response.Rcode == dns.RcodeSuccess {
		state, err := classifyProofResponse(response, expected, ProofAuthoritative)
		if err != nil {
			return 0, fmt.Errorf("%w: authoritative RRset differs or is ambiguous", ErrPublishConflict)
		}
		return state, nil
	}
	if response.Rcode != dns.RcodeNameError || !response.Authoritative || len(response.Answer) != 0 || len(response.Ns) != 1 {
		return 0, fmt.Errorf("%w: response is not authoritative absence", ErrPublishConflict)
	}
	soa, ok := response.Ns[0].(*dns.SOA)
	if !ok || soa.Hdr.Class != dns.ClassINET || !absoluteCanonicalName(soa.Hdr.Name) ||
		!dns.IsSubDomain(soa.Hdr.Name, expected.Owner) {
		return 0, fmt.Errorf("%w: NXDOMAIN lacks matching SOA authority", ErrPublishConflict)
	}
	return ProofAbsent, nil
}

// validateExpectedTXT applies the content contract of the expectation's record
// kind: key records must parse as closed DKIM key records, the Domain Policy
// kind must be exactly the managed record at its _domainkey owner.
func validateExpectedTXT(expected ExpectedTXT) error {
	if !absoluteCanonicalName(expected.Owner) {
		return errors.New("invalid DKIM2 DNS expectation")
	}
	switch expected.Kind {
	case RecordKindKey:
		if validateDKIMContent(expected.Content) != nil {
			return errors.New("invalid DKIM2 DNS expectation")
		}
	case RecordKindDomainPolicy:
		if !validDomainPolicyExpectation(expected) {
			return errors.New("invalid DKIM2 DNS expectation")
		}
	default:
		return errors.New("invalid DKIM2 DNS expectation")
	}
	return nil
}

func validateZoneOwner(zone string, expected ExpectedTXT) error {
	if err := validateExpectedTXT(expected); err != nil || !absoluteCanonicalName(zone) || !dns.IsSubDomain(zone, expected.Owner) {
		return errors.New("invalid absolute DKIM2 DNS zone or owner")
	}
	return nil
}

// ValidateResolvedUpdateZone proves that one SOA-bearing authority is the
// canonical logical zone or an enclosing parent and still owns the record.
func ValidateResolvedUpdateZone(logicalZone, resolvedZone string, expected ExpectedTXT) error {
	if !eligibleUpdateZone(logicalZone) || !eligibleUpdateZone(resolvedZone) ||
		validateZoneOwner(logicalZone, expected) != nil || validateZoneOwner(resolvedZone, expected) != nil ||
		!dns.IsSubDomain(resolvedZone, logicalZone) {
		return errors.New("invalid resolved DKIM2 DNS update zone")
	}
	return nil
}

func eligibleUpdateZone(value string) bool {
	return absoluteCanonicalName(value) && len(dns.SplitDomainName(value)) >= 2
}

func absoluteCanonicalName(value string) bool {
	if value == "" || value != strings.ToLower(value) || dns.Fqdn(value) != value || strings.Contains(value, "\\") {
		return false
	}
	_, ok := dns.IsDomainName(value)
	return ok
}

func validateDKIMContent(content string) error {
	_, _, err := parseDKIMContent(content)
	return err
}

// matchingDKIMContent accepts exact records and equivalent canonical RSA encodings.
func matchingDKIMContent(expected, observed string) bool {
	if expected == observed {
		return validateDKIMContent(expected) == nil
	}
	expectedAlgorithm, expectedPublic, err := parseDKIMContent(expected)
	if err != nil {
		return false
	}
	defer clear(expectedPublic)
	observedAlgorithm, observedPublic, err := parseDKIMContent(observed)
	if err != nil || observedAlgorithm != expectedAlgorithm {
		clear(observedPublic)
		return false
	}
	defer clear(observedPublic)
	return bytes.Equal(expectedPublic, observedPublic) ||
		dkim2model.DNSPublicKeyMatchesSPKI(expectedAlgorithm, expectedPublic, observedPublic) ||
		dkim2model.DNSPublicKeyMatchesSPKI(expectedAlgorithm, observedPublic, expectedPublic)
}

// parseDKIMContent validates the closed key-record shape and returns detached public bytes.
// RFC 6376 makes h= optional; omission permits sha256 and is therefore
// equivalent to the generated sha256-only record for the intended key use.
func parseDKIMContent(content string) (dkim2model.Algorithm, []byte, error) {
	parts := strings.Split(content, ";")
	values := make(map[string]string, len(parts))
	for index, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			return "", nil, errors.New("empty DKIM tag")
		}
		pair := strings.SplitN(part, "=", 2)
		if len(pair) != 2 || pair[0] == "" {
			return "", nil, errors.New("malformed DKIM tag")
		}
		if _, duplicate := values[pair[0]]; duplicate {
			return "", nil, errors.New("duplicate DKIM tag")
		}
		if index == 0 && (pair[0] != "v" || pair[1] != "DKIM1") {
			return "", nil, errors.New("invalid DKIM version")
		}
		values[pair[0]] = pair[1]
	}
	keyType, keyTypePresent := values["k"]
	algorithm, known := dkim2model.AlgorithmForDNSKeyType(keyType, keyTypePresent)
	if len(values) < 3 || len(values) > 4 || values["p"] == "" || !keyTypePresent || !known {
		return "", nil, errors.New("invalid DKIM key record")
	}
	for tag := range values {
		if tag != "v" && tag != "k" && tag != "h" && tag != "p" {
			return "", nil, errors.New("invalid DKIM key record")
		}
	}
	if hash, present := values["h"]; !algorithm.DNSHashAllowed(hash, present) {
		return "", nil, errors.New("invalid DKIM key record")
	}
	public, err := base64.StdEncoding.Strict().DecodeString(values["p"])
	if err != nil || !algorithm.ValidDNSPayload(public) {
		clear(public)
		return "", nil, errors.New("invalid DKIM public key")
	}
	return algorithm, public, nil
}

func readTSIGBytes(path string) (result []byte, resultErr error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); resultErr == nil && closeErr != nil {
			clear(result)
			result = nil
			resultErr = closeErr
		}
	}()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "Key:") {
			value := []byte(strings.TrimSpace(strings.TrimPrefix(line, "Key:")))
			if len(value) == 0 {
				return nil, errors.New("empty TSIG credential")
			}
			return value, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("TSIG credential is missing")
}

func exchangeDNS(ctx context.Context, client *dns.Client, msg *dns.Msg, address string) (*dns.Msg, error) {
	response, _, err := client.ExchangeContext(ctx, msg, address)
	return response, err
}

// validateRotationUpdateResponse requires an authenticated matching success response.
func validateRotationUpdateResponse(response, request *dns.Msg) error {
	if err := validateRotationUpdateAuthentication(response, request); err != nil {
		return err
	}
	if response.Rcode != dns.RcodeSuccess {
		return errors.New("DKIM2 DNS update response was not successful")
	}
	return nil
}

// validateRotationUpdateAuthentication validates the signed response envelope independently of its RCODE.
func validateRotationUpdateAuthentication(response, request *dns.Msg) error {
	if request == nil || response == nil || !response.Response || response.Truncated ||
		response.Id != request.Id || response.Opcode != dns.OpcodeUpdate {
		return errors.New("invalid DKIM2 DNS update response")
	}
	if response.IsTsig() == nil {
		return errors.New("DKIM2 DNS update response lacks authentication")
	}
	return nil
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

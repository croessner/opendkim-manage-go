package dnsupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	testPolicyOwner   = "_domainkey.example.test."
	testForeignToken  = "synthetic-verification-token=protected-value"
	testForeignRFC487 = "o=~"
)

// policyTXT builds one TXT RR at the test policy owner with the given chunks and TTL.
func policyTXT(ttl uint32, chunks ...string) *dns.TXT {
	return &dns.TXT{Hdr: dns.RR_Header{Name: testPolicyOwner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: chunks}
}

// policyResponse builds one direct TXT response for the test policy owner.
func policyResponse(authoritative, recursive bool, rcode int, answer ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(testPolicyOwner, dns.TypeTXT)
	m.Response = true
	m.Authoritative = authoritative
	m.RecursionAvailable = recursive
	m.Rcode = rcode
	m.Answer = answer
	if len(answer) == 0 {
		m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET}}}
	}
	return m
}

// testPolicyExpectation returns the managed expectation for example.test.
func testPolicyExpectation(t *testing.T) ExpectedTXT {
	t.Helper()
	expected, err := NewDomainPolicyExpectation("example.test")
	if err != nil {
		t.Fatal(err)
	}
	return expected
}

// TestNewDomainPolicyExpectationRequiresCanonicalDomain pins the policy owner grammar and the kind-specific content contract.
func TestNewDomainPolicyExpectationRequiresCanonicalDomain(t *testing.T) {
	expected, err := NewDomainPolicyExpectation("example.test")
	if err != nil || expected.Owner != testPolicyOwner || expected.Content != DomainPolicyStrictContent ||
		expected.Kind != RecordKindDomainPolicy {
		t.Fatalf("expectation=%#v err=%v", expected, err)
	}
	for _, domain := range []string{"", ".", "Example.test", "example.test.", "exa mple.test", strings.Repeat("a.", 122) + "test"} {
		if _, err := NewDomainPolicyExpectation(domain); err == nil {
			t.Fatalf("invalid domain %q accepted", domain)
		}
	}
	keyKind := expected
	keyKind.Kind = RecordKindKey
	if validateExpectedTXT(keyKind) == nil {
		t.Fatal("policy content accepted as a key record")
	}
	otherContent := expected
	otherContent.Content = "v=DKIM1; f=strict:other"
	if validateExpectedTXT(otherContent) == nil {
		t.Fatal("non-managed policy content accepted")
	}
	keyOwner := expected
	keyOwner.Owner = "selector._domainkey.example.test."
	if validateExpectedTXT(keyOwner) == nil {
		t.Fatal("policy expectation accepted at a key owner")
	}
}

// TestClassifyDomainPolicyRRsetFiltersCandidates pins the Section 3.8 candidate filter and the closed state table.
func TestClassifyDomainPolicyRRsetFiltersCandidates(t *testing.T) {
	cases := []struct {
		name   string
		chunks [][]string
		want   DomainPolicyState
	}{
		{"no TXT", nil, PolicyAbsent},
		{"only ignored records", [][]string{{testForeignToken}, {testForeignRFC487}, {"v=DKIM2; f=strict"}}, PolicyAbsent},
		{"lowercase version is not a candidate", [][]string{{"v=dkim1; f=strict"}}, PolicyAbsent},
		{"v not first is not a candidate", [][]string{{"k=rsa; v=DKIM1; f=strict"}}, PolicyAbsent},
		{"managed exact", [][]string{{DomainPolicyStrictContent}}, PolicyStrictManaged},
		{"managed beside tokens", [][]string{{testForeignToken}, {DomainPolicyStrictContent}, {testForeignRFC487}}, PolicyStrictManaged},
		{"managed split across strings", [][]string{{"v=DKIM1; ", "f=strict"}}, PolicyStrictManaged},
		{"strict without space", [][]string{{"v=DKIM1;f=strict"}}, PolicyForeignStrict},
		{"strict with WSP around tokens", [][]string{{" v = DKIM1 ;\tf = strict "}}, PolicyForeignStrict},
		{"strict among flags", [][]string{{"v=DKIM1; f=other : strict"}}, PolicyForeignStrict},
		{"strict with trailing separator", [][]string{{"v=DKIM1; f=strict;"}}, PolicyForeignStrict},
		{"escaped tab is WSP", [][]string{{"v=\\009DKIM1; f=strict"}}, PolicyForeignStrict},
		{"strict is case-sensitive", [][]string{{"v=DKIM1; f=Strict"}}, PolicyForeign},
		{"bare version", [][]string{{"v=DKIM1"}}, PolicyForeign},
		{"co-located key record", [][]string{{"v=DKIM1; k=ed25519; p=AAAA"}}, PolicyForeign},
		{"duplicate tag is invalid", [][]string{{"v=DKIM1; f=strict; f=strict"}}, PolicyForeign},
		{"malformed tag-list", [][]string{{"v=DKIM1; f=strict; =x"}}, PolicyForeign},
		{"two candidates", [][]string{{DomainPolicyStrictContent}, {"v=DKIM1"}}, PolicyAmbiguous},
		{"managed duplicated", [][]string{{DomainPolicyStrictContent}, {"v=DKIM1; ", "f=strict"}}, PolicyAmbiguous},
		{"malformed escape", [][]string{{"v=DKIM1\\"}}, PolicyUncertain},
		{"overflowing escape", [][]string{{"v=\\999DKIM1"}}, PolicyUncertain},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			rrset := make([]dns.TXT, 0, len(tt.chunks))
			for _, chunks := range tt.chunks {
				rrset = append(rrset, *policyTXT(300, chunks...))
			}
			if got := classifyDomainPolicyRRset(rrset); got != tt.want {
				t.Fatalf("state=%s want %s", got, tt.want)
			}
		})
	}
}

// TestClassifyDomainPolicyResponseFailsClosed requires envelope, alias, referral, and RRset anomalies to be uncertain.
func TestClassifyDomainPolicyResponseFailsClosed(t *testing.T) {
	cname := &dns.CNAME{Hdr: dns.RR_Header{Name: testPolicyOwner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "policy.provider.test."}
	targetTXT := &dns.TXT{Hdr: dns.RR_Header{Name: "policy.provider.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{DomainPolicyStrictContent}}
	cases := []struct {
		name     string
		response func() *dns.Msg
		channel  ProofChannel
		want     DomainPolicyState
		wantErr  bool
	}{
		{"NXDOMAIN with SOA is absent", func() *dns.Msg { return policyResponse(true, false, dns.RcodeNameError) }, ProofAuthoritative, PolicyAbsent, false},
		{"NODATA with SOA is absent", func() *dns.Msg { return policyResponse(true, false, dns.RcodeSuccess) }, ProofAuthoritative, PolicyAbsent, false},
		{"NODATA without SOA is uncertain", func() *dns.Msg {
			m := policyResponse(true, false, dns.RcodeSuccess)
			m.Ns = nil
			return m
		}, ProofAuthoritative, PolicyUncertain, true},
		{"managed beside token", func() *dns.Msg {
			return policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, testForeignToken), policyTXT(300, DomainPolicyStrictContent))
		}, ProofAuthoritative, PolicyStrictManaged, false},
		{"CNAME with target TXT is uncertain", func() *dns.Msg {
			return policyResponse(true, false, dns.RcodeSuccess, cname, targetTXT)
		}, ProofAuthoritative, PolicyUncertain, true},
		{"referral without authority is uncertain", func() *dns.Msg {
			m := policyResponse(false, false, dns.RcodeSuccess)
			m.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: testPolicyOwner, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.provider.test."}}
			return m
		}, ProofAuthoritative, PolicyUncertain, true},
		{"authoritative answer with NS authority is uncertain", func() *dns.Msg {
			m := policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent))
			m.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.example.test."}}
			return m
		}, ProofAuthoritative, PolicyUncertain, true},
		{"truncated is uncertain", func() *dns.Msg {
			m := policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent))
			m.Truncated = true
			return m
		}, ProofAuthoritative, PolicyUncertain, true},
		{"SERVFAIL is uncertain", func() *dns.Msg { return policyResponse(true, false, dns.RcodeServerFailure) }, ProofAuthoritative, PolicyUncertain, true},
		{"mixed TTL is uncertain", func() *dns.Msg {
			return policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, testForeignToken), policyTXT(600, DomainPolicyStrictContent))
		}, ProofAuthoritative, PolicyUncertain, true},
		{"other owner is uncertain", func() *dns.Msg {
			other := policyTXT(300, DomainPolicyStrictContent)
			other.Hdr.Name = "_domainkey.other.test."
			return policyResponse(true, false, dns.RcodeSuccess, other)
		}, ProofAuthoritative, PolicyUncertain, true},
		{"recursive requires RA and no AA", func() *dns.Msg {
			return policyResponse(true, true, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent))
		}, ProofRecursive, PolicyUncertain, true},
		{"recursive managed", func() *dns.Msg {
			return policyResponse(false, true, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent))
		}, ProofRecursive, PolicyStrictManaged, false},
		{"two candidates are ambiguous evidence", func() *dns.Msg {
			return policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent), policyTXT(300, "v=DKIM1"))
		}, ProofAuthoritative, PolicyAmbiguous, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			observation, err := classifyDomainPolicyResponse(tt.response(), testPolicyOwner, tt.channel)
			if observation.State != tt.want || (err != nil) != tt.wantErr {
				t.Fatalf("state=%s err=%v want %s err=%t", observation.State, err, tt.want, tt.wantErr)
			}
		})
	}
}

// TestBuildDomainPolicyPublishWithoutTXTUsesNXRRSETAndConfiguredTTL pins the RRset-does-not-exist prerequisite and dns.ttl for an empty owner.
func TestBuildDomainPolicyPublishWithoutTXTUsesNXRRSETAndConfiguredTTL(t *testing.T) {
	expected := testPolicyExpectation(t)
	message, err := buildDomainPolicyPublishMessage("example.test.", expected, DomainPolicyObservation{State: PolicyAbsent}, 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(message.Answer) != 1 || message.Answer[0].Header().Class != dns.ClassNONE ||
		message.Answer[0].Header().Rrtype != dns.TypeTXT || message.Answer[0].Header().Name != testPolicyOwner {
		t.Fatalf("prerequisite is not RRset-does-not-exist: %v", message.Answer)
	}
	if len(message.Ns) != 1 {
		t.Fatalf("update section=%v", message.Ns)
	}
	added, ok := message.Ns[0].(*dns.TXT)
	if !ok || added.Hdr.Class != dns.ClassINET || added.Hdr.Ttl != 300 || !reflect.DeepEqual(added.Txt, []string{DomainPolicyStrictContent}) {
		t.Fatalf("added RR=%v", message.Ns[0])
	}
}

// TestBuildDomainPolicyPublishCarriesObservedRRsetVerbatimAndTTL requires a byte-identical prerequisite and the observed RRset TTL.
func TestBuildDomainPolicyPublishCarriesObservedRRsetVerbatimAndTTL(t *testing.T) {
	expected := testPolicyExpectation(t)
	long := strings.Repeat("x", 255)
	response := policyResponse(true, false, dns.RcodeSuccess,
		policyTXT(7200, "first-chunk=", "second chunk with \\\"quote\\\""),
		policyTXT(7200, long),
		policyTXT(7200, testForeignRFC487),
	)
	wire, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	unpacked := new(dns.Msg)
	if err := unpacked.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	observed, err := classifyDomainPolicyResponse(unpacked, testPolicyOwner, ProofAuthoritative)
	if err != nil || observed.State != PolicyAbsent {
		t.Fatalf("observed=%s err=%v", observed.State, err)
	}
	message, err := buildDomainPolicyPublishMessage("example.test.", expected, observed, 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(message.Answer) != len(unpacked.Answer) {
		t.Fatalf("prerequisite has %d RRs, want %d", len(message.Answer), len(unpacked.Answer))
	}
	for index, rr := range message.Answer {
		prerequisite := rr.(*dns.TXT)
		original := unpacked.Answer[index].(*dns.TXT)
		if prerequisite.Hdr.Class != dns.ClassINET || prerequisite.Hdr.Ttl != 0 || prerequisite.Hdr.Name != testPolicyOwner ||
			!reflect.DeepEqual(prerequisite.Txt, original.Txt) {
			t.Fatalf("prerequisite %d differs from readback", index)
		}
		if !reflect.DeepEqual(packedRDATA(t, prerequisite), packedRDATA(t, original)) {
			t.Fatalf("prerequisite %d RDATA is not byte-identical", index)
		}
	}
	added := message.Ns[0].(*dns.TXT)
	if added.Hdr.Ttl != 7200 {
		t.Fatalf("added TTL=%d, want observed RRset TTL 7200", added.Hdr.Ttl)
	}
	if _, err := message.Pack(); err != nil {
		t.Fatalf("update does not pack: %v", err)
	}
}

// TestBuildDomainPolicyWithdrawDeletesOnlyManagedRR requires deletion of only the verbatim managed RR under the full RRset prerequisite.
func TestBuildDomainPolicyWithdrawDeletesOnlyManagedRR(t *testing.T) {
	expected := testPolicyExpectation(t)
	observed := classifyDomainPolicyAnswer([]dns.RR{
		policyTXT(900, testForeignToken),
		policyTXT(900, "v=DKIM1; ", "f=strict"),
	}, testPolicyOwner)
	if observed.State != PolicyStrictManaged {
		t.Fatalf("observed=%s", observed.State)
	}
	message, err := buildDomainPolicyWithdrawMessage("example.test.", expected, observed)
	if err != nil {
		t.Fatal(err)
	}
	if len(message.Answer) != 2 || len(message.Ns) != 1 {
		t.Fatalf("prerequisite=%d update=%d", len(message.Answer), len(message.Ns))
	}
	removed := message.Ns[0].(*dns.TXT)
	if removed.Hdr.Class != dns.ClassNONE || removed.Hdr.Ttl != 0 || removed.Hdr.Rrtype != dns.TypeTXT ||
		!reflect.DeepEqual(removed.Txt, []string{"v=DKIM1; ", "f=strict"}) {
		t.Fatalf("delete RR is not the verbatim managed RR: class=%d txt=%q", removed.Hdr.Class, removed.Txt)
	}
	for _, rr := range message.Answer {
		if rr.Header().Class != dns.ClassINET || rr.Header().Ttl != 0 {
			t.Fatal("value-dependent prerequisite has wrong class or TTL")
		}
	}
}

// TestDomainPolicyBuildersRefuseUnsafeObservations keeps both policy builders and the key builders closed against misuse.
func TestDomainPolicyBuildersRefuseUnsafeObservations(t *testing.T) {
	expected := testPolicyExpectation(t)
	inconsistent := DomainPolicyObservation{State: PolicyAbsent, rrset: []dns.TXT{*policyTXT(300, "v=DKIM1")}, ttl: 300}
	if _, err := buildDomainPolicyPublishMessage("example.test.", expected, inconsistent, 300); err == nil {
		t.Fatal("publish accepted an observation that contradicts its RRset")
	}
	for _, state := range []DomainPolicyState{PolicyStrictManaged, PolicyForeignStrict, PolicyForeign, PolicyAmbiguous, PolicyUncertain, 0} {
		if _, err := buildDomainPolicyPublishMessage("example.test.", expected, DomainPolicyObservation{State: state}, 300); err == nil {
			t.Fatalf("publish accepted state %s", state)
		}
	}
	if _, err := buildDomainPolicyWithdrawMessage("example.test.", expected, DomainPolicyObservation{State: PolicyStrictManaged}); err == nil {
		t.Fatal("withdraw accepted a managed state without observed RR")
	}
	if _, err := buildDomainPolicyPublishMessage("other.test.", expected, DomainPolicyObservation{State: PolicyAbsent}, 300); err == nil {
		t.Fatal("publish accepted a zone that does not enclose the owner")
	}
	if _, err := buildDeleteExactMessage("example.test.", expected); err == nil {
		t.Fatal("whole-RRset key delete accepted the policy kind")
	}
	if _, err := buildCreateIfAbsentMessage("example.test.", expected.Owner, expected.Content, 300); err == nil {
		t.Fatal("key create accepted policy content")
	}
}

// TestKeyPublisherAndRetirerRefuseDomainPolicyKind keeps whole-RRset key writes away from the policy owner.
func TestKeyPublisherAndRetirerRefuseDomainPolicyKind(t *testing.T) {
	cfg := rotationDNSConfig()
	cfg.DNS.TSIGKeyName, cfg.DNS.TSIGKeyFile = "synthetic-key", "/synthetic/key"
	publisher, _ := NewRotationPublisher(cfg)
	publisher.lookup = func(context.Context, ExpectedTXT) (ProofState, error) {
		t.Fatal("key publisher read the policy owner")
		return 0, nil
	}
	if _, err := publisher.PublishIfAbsent(context.Background(), "example.test.", testPolicyExpectation(t)); err == nil {
		t.Fatal("key publisher accepted the policy kind")
	}
	retirer := newTestRetirer(t)
	retirer.observe = func(context.Context, ExpectedTXT) (PresenceState, error) {
		t.Fatal("key retirer read the policy owner")
		return 0, nil
	}
	if _, err := retirer.DeleteExact(context.Background(), "example.test.", testPolicyExpectation(t)); err == nil {
		t.Fatal("key retirer accepted the policy kind")
	}
}

// policyServer is an in-memory authoritative primary for one test zone apex.
type policyServer struct {
	t          *testing.T
	apex       map[string]bool
	referral   bool
	answer     []dns.RR
	rcode      int
	updates    []*dns.Msg
	tsigLoads  int
	afterWrite func(*dns.Msg) []dns.RR
	writeReply func(*dns.Msg) (*dns.Msg, error)
}

// exchange answers SOA and TXT queries and records UPDATE messages.
func (s *policyServer) exchange(_ context.Context, _ *dns.Client, msg *dns.Msg, _ string) (*dns.Msg, error) {
	if msg.Opcode == dns.OpcodeUpdate {
		s.updates = append(s.updates, msg.Copy())
		if s.afterWrite != nil {
			s.answer = s.afterWrite(msg)
		}
		if s.writeReply != nil {
			return s.writeReply(msg)
		}
		response := new(dns.Msg)
		response.SetReply(msg)
		response.SetTsig("synthetic-key.", dns.HmacSHA256, 300, 0)
		return response, nil
	}
	response := new(dns.Msg)
	response.SetReply(msg)
	question := msg.Question[0]
	switch question.Qtype {
	case dns.TypeSOA:
		if s.referral && question.Name == testPolicyOwner {
			response.Authoritative = false
			response.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: testPolicyOwner, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.provider.test."}}
			return response, nil
		}
		response.Authoritative = true
		if s.apex[question.Name] {
			response.Answer = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET}}}
			return response, nil
		}
		for name := range s.apex {
			if dns.IsSubDomain(name, question.Name) {
				response.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET}}}
			}
		}
		return response, nil
	case dns.TypeTXT:
		response.Authoritative = true
		response.Rcode = s.rcode
		response.Answer = s.answer
		if len(s.answer) == 0 {
			response.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET}}}
		}
		return response, nil
	default:
		s.t.Fatalf("unexpected query type %d", question.Qtype)
		return nil, nil
	}
}

// newTestPolicyPublisher binds a publisher to the in-memory primary.
func newTestPolicyPublisher(t *testing.T, server *policyServer) *DomainPolicyPublisher {
	t.Helper()
	cfg := rotationDNSConfig()
	cfg.DNS.TSIGKeyName, cfg.DNS.TSIGKeyFile = "synthetic-key", "/synthetic/key"
	publisher, err := NewDomainPolicyPublisher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	publisher.exchange = server.exchange
	publisher.loadTSIG = func(string) ([]byte, error) { server.tsigLoads++; return []byte("c3ludGhldGlj"), nil }
	return publisher
}

// TestDomainPolicyPublisherResolvesUpdateZoneFromOwner covers delegated, domain, parent, and referral update-zone cases.
func TestDomainPolicyPublisherResolvesUpdateZoneFromOwner(t *testing.T) {
	cases := []struct {
		name     string
		apex     []string
		referral bool
		want     string
	}{
		{"delegated _domainkey apex", []string{testPolicyOwner, "example.test."}, false, testPolicyOwner},
		{"apex at the domain", []string{"example.test."}, false, "example.test."},
		{"apex at the parent", []string{"test."}, false, ""},
		{"apex at a parent of a subdomain", []string{"example.test."}, false, "example.test."},
		{"referral fails closed", []string{"example.test."}, true, ""},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			server := &policyServer{t: t, apex: map[string]bool{}, referral: tt.referral}
			for _, apex := range tt.apex {
				server.apex[apex] = true
			}
			publisher := newTestPolicyPublisher(t, server)
			expected := testPolicyExpectation(t)
			if tt.name == "apex at a parent of a subdomain" {
				var err error
				expected, err = NewDomainPolicyExpectation("mail.example.test")
				if err != nil {
					t.Fatal(err)
				}
			}
			zone, err := publisher.ResolveUpdateZone(context.Background(), expected)
			if tt.want == "" {
				if err == nil {
					t.Fatalf("zone %q accepted", zone)
				}
				return
			}
			if err != nil || zone != tt.want {
				t.Fatalf("zone=%q err=%v want %q", zone, err, tt.want)
			}
			if ValidateResolvedUpdateZone(expected.Owner, zone, expected) != nil {
				t.Fatal("resolved zone does not validate")
			}
		})
	}
}

// TestDomainPolicyPublisherPublishesAbsentWithOneSignedWriteAndReadback pins one signed guarded write followed by readback.
func TestDomainPolicyPublisherPublishesAbsentWithOneSignedWriteAndReadback(t *testing.T) {
	server := &policyServer{t: t, rcode: dns.RcodeSuccess, answer: []dns.RR{policyTXT(3600, testForeignToken)}}
	server.afterWrite = func(*dns.Msg) []dns.RR {
		return []dns.RR{policyTXT(3600, testForeignToken), policyTXT(3600, DomainPolicyStrictContent)}
	}
	publisher := newTestPolicyPublisher(t, server)
	expected := testPolicyExpectation(t)
	observed, err := publisher.Observe(context.Background(), expected)
	if err != nil || observed.State != PolicyAbsent {
		t.Fatalf("observed=%s err=%v", observed.State, err)
	}
	result, err := publisher.Publish(context.Background(), "example.test.", expected, observed)
	if err != nil || result != PublishCreated || server.tsigLoads != 1 || len(server.updates) != 1 {
		t.Fatalf("result=%v err=%v loads=%d updates=%d", result, err, server.tsigLoads, len(server.updates))
	}
	update := server.updates[0]
	if update.IsTsig() == nil || len(update.Answer) != 1 || update.Answer[0].Header().Class != dns.ClassINET {
		t.Fatal("write is not a signed value-dependent update")
	}
	if update.Ns[0].Header().Ttl != 3600 {
		t.Fatalf("added TTL=%d, want observed 3600", update.Ns[0].Header().Ttl)
	}
}

// TestDomainPolicyPublisherNoOpAndRefusalsNeverLoadTSIG requires no-op and refused states to stay TSIG-free and write-free.
func TestDomainPolicyPublisherNoOpAndRefusalsNeverLoadTSIG(t *testing.T) {
	expected := testPolicyExpectation(t)
	cases := []struct {
		name      string
		state     DomainPolicyState
		publish   PublishResult
		publishE  error
		withdraw  DeleteResult
		withdrawE error
	}{
		{"managed", PolicyStrictManaged, PublishAlreadyPresent, nil, 0, ErrDeleteUncertain},
		{"absent", PolicyAbsent, 0, nil, DeleteAlreadyAbsent, nil},
		{"foreign strict", PolicyForeignStrict, 0, ErrPublishConflict, 0, ErrDeleteConflict},
		{"foreign", PolicyForeign, 0, ErrPublishConflict, 0, ErrDeleteConflict},
		{"ambiguous", PolicyAmbiguous, 0, ErrPublishConflict, 0, ErrDeleteConflict},
		{"uncertain", PolicyUncertain, 0, ErrPublishUncertain, 0, ErrDeleteUncertain},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			server := &policyServer{t: t}
			publisher := newTestPolicyPublisher(t, server)
			observation := DomainPolicyObservation{State: tt.state}
			if tt.state != PolicyAbsent {
				result, err := publisher.Publish(context.Background(), "example.test.", expected, observation)
				if result != tt.publish || !errors.Is(err, tt.publishE) {
					t.Fatalf("publish result=%v err=%v", result, err)
				}
			}
			if tt.state != PolicyStrictManaged {
				result, err := publisher.Withdraw(context.Background(), "example.test.", expected, observation)
				if result != tt.withdraw || !errors.Is(err, tt.withdrawE) {
					t.Fatalf("withdraw result=%v err=%v", result, err)
				}
			}
			if server.tsigLoads != 0 || len(server.updates) != 0 {
				t.Fatalf("TSIG loads=%d updates=%d", server.tsigLoads, len(server.updates))
			}
		})
	}
}

// TestDomainPolicyPublisherReconcilesWithoutRetry classifies lost and rejected writes by one readback without a retry.
func TestDomainPolicyPublisherReconcilesWithoutRetry(t *testing.T) {
	lost := func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("synthetic lost response") }
	prerequisiteFailed := func(msg *dns.Msg) (*dns.Msg, error) {
		response := new(dns.Msg)
		response.SetRcode(msg, dns.RcodeNXRrset)
		response.SetTsig("synthetic-key.", dns.HmacSHA256, 300, 0)
		return response, nil
	}
	cases := []struct {
		name     string
		reply    func(*dns.Msg) (*dns.Msg, error)
		readback []dns.RR
		want     PublishResult
		wantErr  error
	}{
		{"lost response with managed readback", lost, []dns.RR{policyTXT(300, DomainPolicyStrictContent)}, PublishAlreadyPresent, nil},
		{"lost response with absent readback", lost, nil, PublishResumable, ErrPublishResumable},
		{"lost response with foreign readback", lost, []dns.RR{policyTXT(300, "v=DKIM1")}, 0, ErrPublishConflict},
		{"prerequisite failure with new token", prerequisiteFailed, []dns.RR{policyTXT(300, testForeignToken)}, PublishResumable, ErrPublishResumable},
		{"prerequisite failure with concurrent foreign candidate", prerequisiteFailed, []dns.RR{policyTXT(300, "v=DKIM1; f=strict:x")}, 0, ErrPublishConflict},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			server := &policyServer{t: t, rcode: dns.RcodeSuccess, writeReply: tt.reply}
			server.afterWrite = func(*dns.Msg) []dns.RR { return tt.readback }
			publisher := newTestPolicyPublisher(t, server)
			expected := testPolicyExpectation(t)
			result, err := publisher.Publish(context.Background(), "example.test.", expected, DomainPolicyObservation{State: PolicyAbsent})
			if result != tt.want || !errors.Is(err, tt.wantErr) || len(server.updates) != 1 || server.tsigLoads != 1 {
				t.Fatalf("result=%v err=%v updates=%d loads=%d", result, err, len(server.updates), server.tsigLoads)
			}
		})
	}
}

// TestDomainPolicyPublisherWithdrawsManagedRecordOnly pins withdrawal reconciliation and the managed-only delete target.
func TestDomainPolicyPublisherWithdrawsManagedRecordOnly(t *testing.T) {
	managedAnswer := []dns.RR{policyTXT(600, testForeignToken), policyTXT(600, DomainPolicyStrictContent)}
	cases := []struct {
		name     string
		reply    func(*dns.Msg) (*dns.Msg, error)
		readback []dns.RR
		want     DeleteResult
		wantErr  error
	}{
		{"signed success and absent readback", nil, []dns.RR{policyTXT(600, testForeignToken)}, DeleteRemoved, nil},
		{"lost response and still managed", func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("lost") }, managedAnswer, DeleteResumable, ErrDeleteResumable},
		{"unsigned response and absent readback", func(msg *dns.Msg) (*dns.Msg, error) {
			response := new(dns.Msg)
			response.SetReply(msg)
			return response, nil
		}, nil, 0, ErrDeleteUncertain},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			server := &policyServer{t: t, rcode: dns.RcodeSuccess, answer: managedAnswer, writeReply: tt.reply}
			server.afterWrite = func(*dns.Msg) []dns.RR { return tt.readback }
			publisher := newTestPolicyPublisher(t, server)
			expected := testPolicyExpectation(t)
			observed, err := publisher.Observe(context.Background(), expected)
			if err != nil || observed.State != PolicyStrictManaged {
				t.Fatalf("observed=%s err=%v", observed.State, err)
			}
			result, err := publisher.Withdraw(context.Background(), "example.test.", expected, observed)
			if result != tt.want || !errors.Is(err, tt.wantErr) || len(server.updates) != 1 {
				t.Fatalf("result=%v err=%v updates=%d", result, err, len(server.updates))
			}
			removed := server.updates[0].Ns
			if len(removed) != 1 || removed[0].Header().Class != dns.ClassNONE ||
				!reflect.DeepEqual(removed[0].(*dns.TXT).Txt, []string{DomainPolicyStrictContent}) {
				t.Fatal("withdrawal did not target only the managed RR")
			}
		})
	}
}

// TestDomainPolicyPublisherStopsBeforeWriteWithoutTSIG requires a TSIG load failure to stop before any update is sent.
func TestDomainPolicyPublisherStopsBeforeWriteWithoutTSIG(t *testing.T) {
	server := &policyServer{t: t}
	publisher := newTestPolicyPublisher(t, server)
	publisher.loadTSIG = func(string) ([]byte, error) { return nil, errors.New("synthetic missing key") }
	if _, err := publisher.Publish(context.Background(), "example.test.", testPolicyExpectation(t), DomainPolicyObservation{State: PolicyAbsent}); err == nil {
		t.Fatal("publish succeeded without TSIG material")
	}
	if len(server.updates) != 0 {
		t.Fatal("unsigned update was sent")
	}
}

// TestProofClientProvesDomainPolicyAcrossIgnoredRecordsAndNegativeCache polls through recursive negative caching and rejects ambiguity.
func TestProofClientProvesDomainPolicyAcrossIgnoredRecordsAndNegativeCache(t *testing.T) {
	cfg := rotationDNSConfig()
	cfg.DKIM2.ProofMaxAttempts = 3
	client, err := NewProofClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.wait = func(context.Context, time.Duration) error { return nil }
	recursiveReads := 0
	client.exchange = func(_ context.Context, _ *dns.Client, msg *dns.Msg, address string) (*dns.Msg, error) {
		var response *dns.Msg
		if address == cfg.DNS.PrimaryNameserver {
			response = policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, testForeignToken), policyTXT(300, DomainPolicyStrictContent))
		} else {
			recursiveReads++
			if recursiveReads == 1 {
				response = policyResponse(false, true, dns.RcodeNameError)
			} else {
				response = policyResponse(false, true, dns.RcodeSuccess, policyTXT(120, DomainPolicyStrictContent), policyTXT(120, testForeignToken))
			}
		}
		response.Id = msg.Id
		return response, nil
	}
	if err := client.ProveAll(context.Background(), []ExpectedTXT{testPolicyExpectation(t)}); err != nil || recursiveReads != 2 {
		t.Fatalf("proof err=%v recursive reads=%d", err, recursiveReads)
	}
	client.exchange = func(_ context.Context, _ *dns.Client, msg *dns.Msg, _ string) (*dns.Msg, error) {
		response := policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent), policyTXT(300, "v=DKIM1"))
		response.Id = msg.Id
		return response, nil
	}
	if err := client.ProveAll(context.Background(), []ExpectedTXT{testPolicyExpectation(t)}); err == nil {
		t.Fatal("ambiguous policy RRset proven")
	}
}

// TestPresenceClientObservesDomainPolicyChannels pins the policy observation contract on both channels.
func TestPresenceClientObservesDomainPolicyChannels(t *testing.T) {
	cfg := rotationDNSConfig()
	client, err := NewPresenceClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.exchange = func(_ context.Context, _ *dns.Client, msg *dns.Msg, address string) (*dns.Msg, error) {
		var response *dns.Msg
		if address == cfg.DNS.PrimaryNameserver {
			if msg.RecursionDesired {
				t.Fatal("authoritative read requested recursion")
			}
			response = policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent))
		} else {
			response = policyResponse(false, true, dns.RcodeSuccess)
		}
		response.Id = msg.Id
		return response, nil
	}
	expected := testPolicyExpectation(t)
	authoritative, err := client.ObserveDomainPolicy(context.Background(), expected, ProofAuthoritative)
	if err != nil || authoritative.State != PolicyStrictManaged {
		t.Fatalf("authoritative=%s err=%v", authoritative.State, err)
	}
	recursive, err := client.ObserveDomainPolicy(context.Background(), expected, ProofRecursive)
	if err != nil || recursive.State != PolicyAbsent {
		t.Fatalf("recursive=%s err=%v", recursive.State, err)
	}
	observation, err := client.ObserveChannels(context.Background(), expected)
	if err != nil || observation.Authoritative != PresenceExact || observation.Recursive != PresenceAbsent {
		t.Fatalf("generic presence=%s err=%v", observation, err)
	}
}

// TestDomainPolicyObservationNeverExposesTXTContent keeps foreign TXT content and endpoints out of every formatter.
func TestDomainPolicyObservationNeverExposesTXTContent(t *testing.T) {
	observation := classifyDomainPolicyAnswer([]dns.RR{policyTXT(300, testForeignToken), policyTXT(300, "v=DKIM1; f=secret-flag")}, testPolicyOwner)
	if observation.State != PolicyForeign {
		t.Fatalf("state=%s", observation.State)
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := observation.MarshalText()
	for _, rendered := range []string{
		fmt.Sprint(observation), fmt.Sprintf("%v", observation), fmt.Sprintf("%+v", observation),
		fmt.Sprintf("%#v", observation), string(encoded), string(text),
		fmt.Sprintf("%v", &DomainPolicyPublisher{primary: "192.0.2.1:53", tsigFile: "/synthetic/key"}),
	} {
		for _, forbidden := range []string{"protected-value", "secret-flag", "192.0.2.1", "/synthetic/key"} {
			if strings.Contains(rendered, forbidden) {
				t.Fatalf("formatted output exposes %q: %s", forbidden, rendered)
			}
		}
	}
}

// packedRDATA returns the wire RDATA of one TXT RR independent of its header.
func packedRDATA(t *testing.T, rr *dns.TXT) []byte {
	t.Helper()
	copyRR := &dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: rr.Txt}
	buffer := make([]byte, dns.Len(copyRR)+16)
	length, err := dns.PackRR(copyRR, buffer, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return buffer[:length]
}

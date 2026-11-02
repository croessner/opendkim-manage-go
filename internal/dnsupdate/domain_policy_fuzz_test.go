package dnsupdate

import (
	"testing"

	"github.com/miekg/dns"
)

// FuzzDomainPolicyResponseClassifier requires the candidate-aware classifier
// to stay total and closed on arbitrary wire messages, and the publish builder
// to accept only observations that re-classify as absent.
func FuzzDomainPolicyResponseClassifier(f *testing.F) {
	for _, response := range []*dns.Msg{
		policyResponse(true, false, dns.RcodeSuccess, policyTXT(300, DomainPolicyStrictContent), policyTXT(300, testForeignToken)),
		policyResponse(true, false, dns.RcodeNameError),
		policyResponse(false, true, dns.RcodeSuccess, policyTXT(60, "v=DKIM1; f=strict:x")),
	} {
		wire, err := response.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
	}
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 64<<10 {
			t.Skip()
		}
		message := new(dns.Msg)
		if err := message.Unpack(input); err != nil {
			return
		}
		for _, channel := range []ProofChannel{ProofAuthoritative, ProofRecursive} {
			observation, err := classifyDomainPolicyResponse(message, testPolicyOwner, channel)
			if err != nil && observation.State != PolicyUncertain {
				t.Fatalf("error with non-uncertain state %s", observation.State)
			}
			if observation.State < PolicyUncertain || observation.State > PolicyAmbiguous {
				t.Fatalf("state outside the closed vocabulary: %d", observation.State)
			}
			expected := ExpectedTXT{Owner: testPolicyOwner, Content: DomainPolicyStrictContent, Kind: RecordKindDomainPolicy}
			if _, buildErr := buildDomainPolicyPublishMessage("example.test.", expected, observation, 300); (buildErr == nil) != (observation.State == PolicyAbsent) {
				t.Fatalf("publish builder disagrees with state %s: %v", observation.State, buildErr)
			}
		}
	})
}

// FuzzDomainPolicyPayload keeps the candidate filter and tag-list parser total.
func FuzzDomainPolicyPayload(f *testing.F) {
	for _, seed := range []string{DomainPolicyStrictContent, " v = DKIM1 ; f = a : strict ;", "v=DKIM1\\", "v=\\009DKIM1", testForeignRFC487} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, payload string) {
		if len(payload) > 4096 {
			t.Skip()
		}
		state := classifyDomainPolicyRRset([]dns.TXT{{Hdr: dns.RR_Header{Name: testPolicyOwner}, Txt: []string{payload}}})
		if state == PolicyStrictManaged && payload != DomainPolicyStrictContent {
			if decoded, ok := decodeTXTPresentation([]string{payload}); !ok || decoded != DomainPolicyStrictContent {
				t.Fatal("non-managed payload classified as managed")
			}
		}
	})
}

package dnsupdate

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
)

// TestParseDKIMContentAcceptsMLDSA44Records proves the strict rotation parser
// accepts exactly "v=DKIM1; k=mldsa44; p=<1312-byte key>" without h=, rejects
// any hash or non-canonical key type, and that the record is published as
// bounded TXT strings that reassemble to the exact content.
func TestParseDKIMContentAcceptsMLDSA44Records(t *testing.T) {
	public := bytes.Repeat([]byte{0x6b}, dkim2model.MLDSA44PublicKeyBytes)
	content, err := dkim2model.DNSKeyRecord(dkim2model.AlgorithmMLDSA44, public)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(public)
	if len(encoded) != 1752 || content != "v=DKIM1; k=mldsa44; p="+encoded {
		t.Fatalf("mldsa44 record length = %d", len(content))
	}
	algorithm, decoded, err := parseDKIMContent(content)
	if err != nil || algorithm != dkim2model.AlgorithmMLDSA44 || !bytes.Equal(decoded, public) {
		t.Fatalf("parseDKIMContent(mldsa44) algorithm=%q error=%v", algorithm, err)
	}
	for _, bad := range []string{
		"v=DKIM1; k=mldsa44; h=sha256; p=" + encoded,
		"v=DKIM1; k=MLDSA44; p=" + encoded,
		"v=DKIM1; k=mldsa65; p=" + encoded,
	} {
		if _, _, err := parseDKIMContent(bad); err == nil {
			t.Fatalf("parseDKIMContent(%q) accepted", bad[:30])
		}
	}
	if !matchingDKIMContent(content, content) {
		t.Fatal("identical mldsa44 records do not match")
	}
	other := bytes.Clone(public)
	other[0] ^= 0x01
	otherContent, err := dkim2model.DNSKeyRecord(dkim2model.AlgorithmMLDSA44, other)
	if err != nil || matchingDKIMContent(content, otherContent) {
		t.Fatal("different mldsa44 keys match")
	}
	chunks := txtChunks(content)
	if len(chunks) != 7 || strings.Join(chunks, "") != content {
		t.Fatalf("txtChunks(mldsa44) = %d chunks", len(chunks))
	}
	for _, chunk := range chunks {
		if len(chunk) > 255 {
			t.Fatalf("TXT chunk length %d exceeds one character-string", len(chunk))
		}
	}
}

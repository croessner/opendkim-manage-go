package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/croessner/opendkim-manage-go/internal/cli"
	"github.com/croessner/opendkim-manage-go/internal/dkim2model"
	"github.com/croessner/opendkim-manage-go/internal/dnsupdate"
)

// maxDomainPolicyDomains bounds one --domain-policy invocation so that the
// two-phase run stays bounded by the lifecycle deadline.
const maxDomainPolicyDomains = 64

// dkim2DomainPolicyPublisher is the narrow TSIG-guarded write path for the
// managed Domain Policy Record.
type dkim2DomainPolicyPublisher interface {
	ResolveUpdateZone(context.Context, dnsupdate.ExpectedTXT) (string, error)
	Observe(context.Context, dnsupdate.ExpectedTXT) (dnsupdate.DomainPolicyObservation, error)
	Publish(context.Context, string, dnsupdate.ExpectedTXT, dnsupdate.DomainPolicyObservation) (dnsupdate.PublishResult, error)
	Withdraw(context.Context, string, dnsupdate.ExpectedTXT, dnsupdate.DomainPolicyObservation) (dnsupdate.DeleteResult, error)
}

// dkim2DomainPolicyObserver is the read-only, TSIG-free policy observation path.
type dkim2DomainPolicyObserver interface {
	ObserveDomainPolicy(context.Context, dnsupdate.ExpectedTXT, dnsupdate.ProofChannel) (dnsupdate.DomainPolicyObservation, error)
}

// domainPolicyStep is one phase-one decision for one canonical domain.
type domainPolicyStep struct {
	domain   string
	expected dnsupdate.ExpectedTXT
	zone     string
	observed dnsupdate.DomainPolicyObservation
	write    bool
	outcome  string
}

// validateDomainPolicyScope bounds the canonical domain set of the DNS-only
// policy command and forbids every key-generation scope.
func validateDomainPolicyScope(o *cli.Options, domains, selectors []string) error {
	if len(domains) == 0 || len(domains) > maxDomainPolicyDomains || len(selectors) != 0 || o.KeyType != "" ||
		o.ResumeGenerationSet || o.PrepareOnly {
		return fmt.Errorf("DKIM2 domain policy requires 1 to %d domains and forbids key scope", maxDomainPolicyDomains)
	}
	if o.DomainPolicy.Writes() != o.UpdateDNS || (!o.DomainPolicy.Writes() && (o.DryRun || o.Yes)) {
		return errors.New("DKIM2 domain policy strict and none require --update-dns; show is read-only")
	}
	for _, domain := range domains {
		if _, err := dnsupdate.NewDomainPolicyExpectation(domain); err != nil {
			return errors.New("DKIM2 domain policy owner is not a valid DNS name")
		}
	}
	return nil
}

// reportDomainPolicyAdvisory prints the textual subdomain-signer advisory
// before any strict authorization. It reads no directory state.
func (m *DKIM2Manager) reportDomainPolicyAdvisory() error {
	domains, err := m.domainPolicyDomains()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(m.out,
		"Advisory: f=strict removes the Draft-09 upward Authentic From match for %s only.\n"+
			"Verifiers will fail mail whose From domain is one of these domains when its only DKIM2 signatures use a\n"+
			"subdomain d= (from_subdomain_forbidden). This tool cannot see every signer; confirm that no subdomain\n"+
			"signer, including third-party senders, relies on that match.\n",
		strings.Join(domains, ", "))
	if err != nil {
		return errors.New("DKIM2 domain policy advisory reporting failed")
	}
	return nil
}

// domainPolicyDomains returns the validated canonical domains in canonical order.
func (m *DKIM2Manager) domainPolicyDomains() ([]string, error) {
	domains, err := canonicalUnique(m.opts.Domains, dkim2model.CanonicalDomain)
	if err != nil || len(domains) == 0 || len(domains) > maxDomainPolicyDomains {
		return nil, errors.New("invalid DKIM2 domain policy domain set")
	}
	sort.Strings(domains)
	return domains, nil
}

// domainPolicy dispatches the DNS-only Domain Policy Record command. It never
// reads or writes LDAP.
func (m *DKIM2Manager) domainPolicy(ctx context.Context) error {
	domains, err := m.domainPolicyDomains()
	if err != nil {
		return err
	}
	switch m.opts.DomainPolicy {
	case cli.DomainPolicyShow:
		return m.showDomainPolicy(ctx, domains)
	case cli.DomainPolicyStrict, cli.DomainPolicyNone:
		return m.applyDomainPolicy(ctx, domains)
	default:
		return errors.New("DKIM2 domain policy action is invalid")
	}
}

// showDomainPolicy reports the closed authoritative and recursive state of
// every domain without TSIG access. Observed TXT content is never printed.
func (m *DKIM2Manager) showDomainPolicy(ctx context.Context, domains []string) error {
	if m.newPolicyObserver == nil {
		return errors.New("DKIM2 domain policy DNS observer is unavailable")
	}
	observer, err := m.newPolicyObserver(m.cfg)
	if err != nil || observer == nil {
		return errors.New("DKIM2 domain policy DNS observer is unavailable")
	}
	for _, domain := range domains {
		expected, err := dnsupdate.NewDomainPolicyExpectation(domain)
		if err != nil {
			return errors.New("DKIM2 domain policy owner is not a valid DNS name")
		}
		authoritative, authErr := observer.ObserveDomainPolicy(ctx, expected, dnsupdate.ProofAuthoritative)
		if isContextError(authErr) {
			return errors.New("DKIM2 domain policy observation deadline expired")
		}
		recursive, recErr := observer.ObserveDomainPolicy(ctx, expected, dnsupdate.ProofRecursive)
		if isContextError(recErr) {
			return errors.New("DKIM2 domain policy observation deadline expired")
		}
		if err := m.reportDomainPolicyLine(domain, "authoritative="+authoritative.State.String(),
			"recursive="+recursive.State.String()); err != nil {
			return err
		}
	}
	return nil
}

// applyDomainPolicy runs the two-phase strict/none command: phase one resolves
// and classifies every domain without TSIG access, phase two writes only after
// every domain classified safely. Dry-run stops after phase one.
func (m *DKIM2Manager) applyDomainPolicy(ctx context.Context, domains []string) error {
	if m.newPolicyPublisher == nil {
		return errors.New("DKIM2 domain policy DNS publisher is unavailable")
	}
	publisher, err := m.newPolicyPublisher(m.cfg)
	if err != nil || publisher == nil {
		return errors.New("DKIM2 domain policy DNS publisher is unavailable")
	}
	strict := m.opts.DomainPolicy == cli.DomainPolicyStrict
	var proof dkim2RotationProof
	var observer dkim2DomainPolicyObserver
	if !m.opts.DryRun {
		if strict {
			if m.newRotationProof != nil {
				proof, err = m.newRotationProof(m.cfg)
			}
			if err != nil || proof == nil {
				return errors.New("DKIM2 DNS proof client is unavailable")
			}
		} else {
			if m.newPolicyObserver != nil {
				observer, err = m.newPolicyObserver(m.cfg)
			}
			if err != nil || observer == nil {
				return errors.New("DKIM2 domain policy DNS observer is unavailable")
			}
		}
	}
	steps, err := m.planDomainPolicy(ctx, publisher, domains, strict)
	if err != nil {
		return err
	}
	if m.opts.DryRun {
		for _, step := range steps {
			action := "none"
			if step.write {
				action = string(m.opts.DomainPolicy)
			}
			if err := m.reportDomainPolicyLine(step.domain, "state="+step.observed.State.String(),
				"planned="+action, "dry-run"); err != nil {
				return err
			}
		}
		return nil
	}
	return m.executeDomainPolicy(ctx, publisher, proof, observer, steps, strict)
}

// planDomainPolicy resolves the update zone from each owner and classifies
// its authoritative TXT RRset. Any refusal stops before the first write.
func (m *DKIM2Manager) planDomainPolicy(ctx context.Context, publisher dkim2DomainPolicyPublisher, domains []string, strict bool) ([]domainPolicyStep, error) {
	steps := make([]domainPolicyStep, 0, len(domains))
	for _, domain := range domains {
		expected, err := dnsupdate.NewDomainPolicyExpectation(domain)
		if err != nil {
			return nil, errors.New("DKIM2 domain policy owner is not a valid DNS name")
		}
		zone, err := publisher.ResolveUpdateZone(ctx, expected)
		if err != nil {
			_ = m.reportDomainPolicyLine(domain, "state=uncertain", "result=refused")
			return nil, errors.New("DKIM2 domain policy update zone is uncertain; no DNS change was made")
		}
		observed, err := publisher.Observe(ctx, expected)
		if err != nil {
			observed = dnsupdate.DomainPolicyObservation{State: dnsupdate.PolicyUncertain}
		}
		step := domainPolicyStep{domain: domain, expected: expected, zone: zone, observed: observed}
		if refusal := step.decide(strict); refusal != nil {
			_ = m.reportDomainPolicyLine(domain, "state="+observed.State.String(), "result=refused")
			return nil, refusal
		}
		steps = append(steps, step)
	}
	return steps, nil
}

// decide maps one authoritative classification to a write or a no-op. Only
// the managed record may be removed; a foreign strict record satisfies strict.
func (s *domainPolicyStep) decide(strict bool) error {
	switch s.observed.State {
	case dnsupdate.PolicyAbsent:
		s.write, s.outcome = strict, "unchanged"
	case dnsupdate.PolicyStrictManaged:
		s.write, s.outcome = !strict, "unchanged"
	case dnsupdate.PolicyForeignStrict:
		if !strict {
			return errors.New("DKIM2 domain policy is a foreign strict record that this tool never removes; no DNS change was made")
		}
		s.outcome = "unchanged-foreign-strict"
	case dnsupdate.PolicyForeign, dnsupdate.PolicyAmbiguous:
		return errors.New("DKIM2 domain policy owner holds a foreign or ambiguous DKIM1 record; no DNS change was made")
	default:
		return errors.New("DKIM2 domain policy state is uncertain; no DNS change was made")
	}
	return nil
}

// executeDomainPolicy performs the phase-two writes in canonical order, then
// proves strict publication on both channels or observes recursive state
// after withdrawal. The first failure stops further writes.
func (m *DKIM2Manager) executeDomainPolicy(ctx context.Context, publisher dkim2DomainPolicyPublisher, proof dkim2RotationProof, observer dkim2DomainPolicyObserver, steps []domainPolicyStep, strict bool) error {
	for index := range steps {
		step := &steps[index]
		if !step.write {
			continue
		}
		var writeErr error
		if strict {
			var published dnsupdate.PublishResult
			published, writeErr = publisher.Publish(ctx, step.zone, step.expected, step.observed)
			step.outcome = "published"
			if published == dnsupdate.PublishAlreadyPresent {
				step.outcome = "unchanged"
			}
		} else {
			var withdrawn dnsupdate.DeleteResult
			withdrawn, writeErr = publisher.Withdraw(ctx, step.zone, step.expected, step.observed)
			step.outcome = "withdrawn"
			if withdrawn == dnsupdate.DeleteAlreadyAbsent {
				step.outcome = "unchanged"
			}
		}
		if writeErr != nil {
			step.outcome = domainPolicyFailure(writeErr)
			for later := index + 1; later < len(steps); later++ {
				if steps[later].write {
					steps[later].outcome = "not-started"
				}
			}
			_ = m.reportDomainPolicySteps(steps)
			return errors.New("DKIM2 domain policy DNS write is conflicting, uncertain, or resumable; rerun to converge")
		}
	}
	if strict {
		var records []dnsupdate.ExpectedTXT
		for _, step := range steps {
			if step.observed.State != dnsupdate.PolicyForeignStrict {
				records = append(records, step.expected)
			}
		}
		if len(records) != 0 && proof.ProveAll(ctx, records) != nil {
			_ = m.reportDomainPolicySteps(steps)
			return errors.New("DKIM2 domain policy DNS proof is pending, conflicting, or uncertain")
		}
		return m.reportDomainPolicySteps(steps)
	}
	for _, step := range steps {
		recursive, err := observer.ObserveDomainPolicy(ctx, step.expected, dnsupdate.ProofRecursive)
		if isContextError(err) {
			return errors.New("DKIM2 domain policy observation deadline expired")
		}
		if err := m.reportDomainPolicyLine(step.domain, "result="+step.outcome,
			"recursive="+recursive.State.String()); err != nil {
			return err
		}
	}
	return nil
}

// domainPolicyFailure maps one write error to a closed outcome label.
func domainPolicyFailure(err error) string {
	switch {
	case errors.Is(err, dnsupdate.ErrPublishResumable), errors.Is(err, dnsupdate.ErrDeleteResumable):
		return "resumable"
	case errors.Is(err, dnsupdate.ErrPublishConflict), errors.Is(err, dnsupdate.ErrDeleteConflict):
		return "conflict"
	default:
		return "failed"
	}
}

// reportDomainPolicySteps prints one closed result line per domain.
func (m *DKIM2Manager) reportDomainPolicySteps(steps []domainPolicyStep) error {
	for _, step := range steps {
		if err := m.reportDomainPolicyLine(step.domain, "result="+step.outcome); err != nil {
			return err
		}
	}
	return nil
}

// reportDomainPolicyLine emits one line with the canonical domain and closed
// labels only; observed TXT content never reaches the output.
func (m *DKIM2Manager) reportDomainPolicyLine(domain string, fields ...string) error {
	if _, err := fmt.Fprintf(m.out, "DKIM2 domain-policy domain=%s %s\n", domain, strings.Join(fields, " ")); err != nil {
		return errors.New("DKIM2 domain policy reporting failed")
	}
	return nil
}

// isContextError reports whether an observation ended because its context ended.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// Compile-time proof that the production DNS types satisfy the narrow ports.
var (
	_ dkim2DomainPolicyPublisher = (*dnsupdate.DomainPolicyPublisher)(nil)
	_ dkim2DomainPolicyObserver  = (*dnsupdate.PresenceClient)(nil)
)

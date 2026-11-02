# DKIM2 Domain Policy Record

Status: source-code implementation contract. This document does not claim a
deployment, a verifier rollout, or that any subdomain signer has been audited.

Protocol baseline: `draft-ietf-dkim-dkim2-spec-09` Section 3.8 (Domain Policy
Record) and Section 11.1 (upward Authentic From match). The command extends
only `mode: dkim2`. It is DNS-only: it neither reads nor writes LDAP, never
touches key generations, campaigns, retention, or key records, and is
rejected in `mode: opendkim`.

## Record

- Owner: `_domainkey.<domain>.` for a canonical lowercase ASCII LDH domain.
  U-labels and non-canonical input are rejected through the shared domain
  grammar; there is no IDNA mapping.
- Managed content: exactly `v=DKIM1; f=strict`. The tool writes it as one
  character-string; classification compares the concatenated character-strings
  of each TXT record, so a record split differently is still the managed
  record, and `none` removes it with its observed character-strings.
- The `strict` flag removes the Section 11.1 upward match for exactly that
  domain. It is not inherited by subdomains.

## Command

```text
--mode dkim2 --domain-policy strict --domain a.example.test [--domain ...] --update-dns --dry-run|--yes|--interactive
--mode dkim2 --domain-policy none   --domain a.example.test [--domain ...] --update-dns --dry-run|--yes|--interactive
--mode dkim2 --domain-policy show   --domain a.example.test [--domain ...]
```

- `--domain-policy` is one primary command and is mutually exclusive with every
  other primary command. It forbids `--selectorname`, `--keytype`,
  `--prepare-only`, `--resume-generation`, retirement controls, and force
  scope.
- `strict` and `none` require `--update-dns`. Write authorization is the
  common DKIM2 rule: `--yes` or an affirmative `--interactive` answer;
  `--dry-run` needs neither.
- `show` is read-only and rejects `--update-dns`, `--dry-run`, `--yes`, and
  `--interactive`. It needs only the primary and recursive nameservers, never
  TSIG configuration.
- `strict` and `none` validate the complete DNS configuration, including the
  TSIG key name and file path, also under `--dry-run`; the TSIG file itself is
  never opened by a dry-run.
- Authoritative answers from the primary must not carry authority-section
  padding: a positive answer with the zone NS RRset in the authority section is
  classified uncertain and refused, as for key records. Configure the primary
  with `minimal-responses yes` (BIND) or an equivalent setting.
- Domains must already be canonical, must be unique, and are bounded to 64 per
  invocation. They are processed in canonical (sorted) order.

## Classification

The authoritative TXT RRset at the owner is classified by one candidate-aware
classifier. Each TXT record's character-strings are decoded and concatenated;
a record is a candidate only when its first tag-spec is `v=` with the exact
value `DKIM1` (WSP around tokens allowed). Records that are not candidates,
such as verification tokens or RFC 4870 `o=~`, are ignored and preserved.

| Authoritative evidence | State |
| --- | --- |
| No candidate (including NXDOMAIN or NODATA with an enclosing SOA) | `absent` |
| One candidate, byte-exact managed content | `strict-managed` |
| One candidate, valid tag-list whose `f=` flags contain case-sensitive `strict` | `foreign-strict` |
| One other candidate (no strict flag or invalid tag-list) | `foreign` |
| More than one candidate | `ambiguous` |
| Non-authoritative answer, referral, NS authority, CNAME/DNAME or any non-TXT RR, wrong owner or class, mixed TTLs, truncation, SERVFAIL or other RCODE, NODATA without SOA, malformed escape | `uncertain` |

| State | `strict` | `none` |
| --- | --- | --- |
| `absent` | publish | unchanged |
| `strict-managed` | unchanged (still proven) | withdraw |
| `foreign-strict` | unchanged, not written, not proven | refused |
| `foreign` | refused | refused |
| `ambiguous` | refused | refused |
| `uncertain` | refused | refused |

The tool never removes a record it did not write and never echoes observed TXT
content. Output lines contain only the canonical domain and closed labels.

## Execution

Phase one resolves the update zone and classifies every domain without
opening TSIG material. Any refusal stops the run before the first write. A
dry-run prints the phase-one plan and stops.

The update zone is resolved from the owner `_domainkey.<domain>.` itself: an
SOA at the owner (a delegated `_domainkey` zone) is used directly, otherwise
the nearest enclosing SOA-bearing zone that the primary serves
authoritatively. A referral or non-authoritative SOA answer fails closed. The
resolved zone must still enclose the owner.

Phase two writes in canonical order. Each write is one TSIG-signed RFC 2136
UPDATE over TCP to the primary, with the TSIG secret loaded for that write
only and cleared afterwards:

- `strict` adds exactly the managed RR. When the owner already holds a TXT
  RRset, the added RR carries the observed RRset TTL so preserved records keep
  their TTL; `dns.ttl` applies only when no TXT RRset exists.
- `none` deletes exactly the observed managed RR (delete an RR from an RRset)
  with its verbatim character-strings.
- Both writes carry an RFC 2136 Section 2.4.2 value-dependent prerequisite
  equal to the complete observed TXT RRset, with every RR copied verbatim
  (character-string boundaries are part of the comparison), or the Section
  2.4.4 "RRset does not exist" prerequisite when no TXT existed. A concurrent
  change at the owner therefore aborts the write on the server instead of
  creating a second candidate.

After every write, including a lost or rejected response, one fresh
authoritative readback classifies the outcome. Writes are never retried. A
write whose readback still shows the old state is `resumable`; a foreign or
ambiguous readback is `conflict`; anything else unclassified is `failed`. The
first failure stops further writes, and every domain is reported as
`published`, `withdrawn`, `unchanged`, `unchanged-foreign-strict`,
`resumable`, `conflict`, `failed`, or `not-started`. Rerunning the same
command converges.

After all `strict` writes, every domain whose final state is the managed
record is proven authoritative first and then recursive under the configured
proof bounds (`proof_poll_interval_seconds`, `proof_max_attempts`, capped by
`run_timeout_seconds`). Negative caching on the recursive channel is polled,
not treated as failure. `none` uses the authoritative readback only and
reports the recursive state as an observation; a recursive cache that still
holds the withdrawn record is never polled and never a reason to repeat the
deletion.

All policy writes take the DKIM2 run deadline and the process-local lifecycle
mutation fence. The command never constructs the legacy eager DNS writer.

## Advisory

Before any `strict` authorization, including dry-run, the command prints a
textual advisory: `f=strict` removes the upward Authentic From match, so
Draft-09 verifiers fail mail whose From domain is the target domain when its
only DKIM2 signatures use a subdomain `d=` (`from_subdomain_forbidden`). The
tool cannot see third-party subdomain signers and therefore does not list
configured profiles; operators must confirm independently that no subdomain
signer relies on that match.

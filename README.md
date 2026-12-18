# opendkim-manage-go

[![Go Version](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Guardrails](https://github.com/croessner/opendkim-manage-go/actions/workflows/guardrails.yaml/badge.svg)](https://github.com/croessner/opendkim-manage-go/actions/workflows/guardrails.yaml)
[![CodeQL](https://github.com/croessner/opendkim-manage-go/actions/workflows/codeql.yml/badge.svg)](https://github.com/croessner/opendkim-manage-go/actions/workflows/codeql.yml)

`opendkim-manage-go` manages DKIM keys in LDAP and synchronizes their DNS TXT
records through authenticated TSIG updates. Its default `opendkim` mode is a
Go 1.27 rewrite of the legacy Python `opendkim-manage` utility. The separate
`dkim2` mode manages immutable native DKIM2 datasource generations. The
project is distributed under the MIT license.

The current prerelease is `v1.0.0-beta.17`.

## Features

- Select either the legacy OpenDKIM or native DKIM2 LDAP model
- Manage RSA and ED25519 DKIM keys in LDAP
- Generate pure post-quantum ML-DSA-44 (`mldsa44`) DKIM2 credentials beside
  RSA and Ed25519, and extend every DKIM2 binding with one in one campaign
- Replace stored post-quantum composite `mldsa44-ed25519-sha512` DKIM2
  credentials from earlier prereleases with fresh RSA and Ed25519 keys in one
  campaign
- List, create, delete, revoke, activate, rotate, and reorder OpenDKIM selectors
- Create and activate complete immutable DKIM2 datasource generations with
  crash-resumable rotation
- Run default-off, bounded autonomous DKIM2 campaigns that rotate every due
  binding in one generation and retain a configured finite history
- Recover by rebasing a retained DKIM2 generation forward without moving the
  current pointer backward
- Verify published DNS keys before activation
- Run key-age checks and automated lifecycle maintenance
- Add missing keys per domain
- Print zonefile-compatible DKIM records
- Apply authenticated DNS updates with mandatory TSIG validation
- Preview LDAP and DNS changes with `--dry-run`
- Require explicit non-interactive write confirmation with `--yes`
- Load and validate YAML configuration through Viper

## Installation

Install the latest source version:

```bash
go install github.com/croessner/opendkim-manage-go/cmd/opendkim-manage@latest
```

Release archives for Linux on AMD64 and ARM64 are published on the
[GitHub Releases](https://github.com/croessner/opendkim-manage-go/releases)
page.

## Build from source

The repository vendors all dependencies. Build the binary with:

```bash
make build
./bin/opendkim-manage --version
```

The source default is `dev`. Release and container builds replace
`main.version` with Go linker flags:

```bash
go build -mod=vendor -trimpath \
  -ldflags "-X main.version=v1.0.0-beta.1" \
  -o bin/opendkim-manage ./cmd/opendkim-manage
```

Refresh dependencies and the vendor tree before validating a release:

```bash
go get -u ./...
go mod tidy
go mod vendor
GOEXPERIMENT=runtimesecret make release-guardrails
```

## Container image

GitHub Actions publishes multi-architecture images to:

```text
ghcr.io/croessner/opendkim-manage-go
```

The `features` branch publishes `:dev` and `:features`; release tags publish
an image with the exact Git tag. Build and smoke-test an image locally with:

```bash
make image-smoke
```

The runtime image is based on `scratch`, contains only the static binary and
CA certificates, and runs as UID/GID `65532:65532`.

## Configuration

The default configuration path is `/etc/opendkim-manage.yaml`. A complete
example is available in
[`examples/opendkim-manage.yaml`](examples/opendkim-manage.yaml).

The parity and lifecycle contract is documented in
[`docs/specs/PARITY-AND-LIFECYCLE.md`](docs/specs/PARITY-AND-LIFECYCLE.md). Testing
and quality-gate details are in [`docs/TESTING.md`](docs/TESTING.md). The native
rotation and recovery contract is specified separately in
[`docs/specs/DKIM2-ROTATION.md`](docs/specs/DKIM2-ROTATION.md).

### Operating modes

`global.mode` accepts exactly `opendkim` or `dkim2`. Omitting it preserves the
backward-compatible `opendkim` default. `--mode opendkim` or `--mode dkim2`
provides an exact command-line override; an explicitly empty or unknown value
is rejected before an LDAP manager is constructed.

The modes use structurally separate LDAP managers:

- `opendkim` retains the existing mutable selector-object lifecycle, including
  rotation, revocation, deletion, retention, and CNAME slot reconciliation.
- `dkim2` autonomously manages complete immutable native generations. It reads
  retained v2 compatibility state and writes operation-bound v3 campaign
  candidates without importing, executing, or packaging another DKIM project.
  The configured LDAP URI base DN is the dataset base, and the schema must already
  be installed before this mode is used. The dataset base and its fixed
  `ou=generations` child are directory prerequisites; this application creates
  generation-local records and `cn=current`, not those administrative parents.

DKIM2 mode also requires a closed policy configuration:

```yaml
global:
  mode: dkim2

dkim2:
  tenant_id: tenant-example
  profile_use: originator
  rollout: enforce
  compatibility: strict
  feedback_route_id: ""
```

`profile_use` accepts `originator`, `ordinary_transit`, or `delivery_status`
for native key custody; `rollout` accepts `enforce`, `observe`, or `off`; and
`compatibility` accepts only `strict`. DKIM2 identifiers are lowercase ASCII,
start with an alphanumeric character, contain only letters, digits, `.`, `_`,
or `-`, and are limited to 128 bytes.

Each DKIM2 candidate is a complete snapshot of all managed domains. It stores
handles, profiles, credentials, policies, and native key material in one new
generation. Publication validates and reads back the staged subtree before
committing it, then advances `cn=current` with a critical RFC 4528 assertion.
An uncertain, partial, mismatched, stale, or concurrent result fails without
reporting publication success. Committed generations are not edited in place.

Native key material uses distinct canonical encodings:

- LDAP private material is unencrypted PKCS#8 DER.
- LDAP public material is SubjectPublicKeyInfo DER.
- New RSA DNS `p=` data is SubjectPublicKeyInfo DER, matching OpenDKIM mode;
  proof also accepts canonical PKCS#1 `RSAPublicKey` DER for the same key.
- Ed25519 DNS `p=` data is the raw 32-byte public key.
- ML-DSA-44 DNS `p=` data is the raw 1312-byte FIPS 204 public-key encoding.

New DKIM2 keys are `rsa-sha256`, `ed25519-sha256`, `mldsa44`, and
`nistp384-sha384`, in that
canonical order. A profile may contain at most one credential per algorithm
and at most four credentials; every credential uses its own selector and
handle, and selectors are unique across all algorithms of a profile and
across retained history. ML-DSA-44 is covered in
[Post-quantum ML-DSA-44](#post-quantum-ml-dsa-44); composite credentials stored
by earlier prereleases are covered in
[Retired post-quantum composite](#retired-post-quantum-composite).

After interoperability qualification, prefer `--keytype nistp384` for new
profiles. Use `nistp384+mldsa44` for independent parallel test keys and
`four` for an explicit extension of existing RSA, Ed25519 and ML-DSA-44
profiles. The historical `all` selection remains unchanged. Native RSA
issuance defaults to 3072 bits and rejects smaller keys. Existing 2048-bit
keys remain readable. See the [publication and migration checks](docs/specs/DKIM2-ROTATION.md#draft-11-credentials-and-publication).

DKIM2 mode supports only these commands:

- `--list` reports the current generation and bounded public state without
  private material, raw handles, or LDAP DNs.
- `--create --domain ... [--keytype ...]` publishes a new disabled native
  profile and its complete supporting records. A new domain starts with a
  disabled/off policy. `--keytype both` creates distinct RSA and Ed25519
  credentials in canonical order; `--keytype all` adds a third, ML-DSA-44
  credential.
- `--create --resume-generation <G>` explicitly recovers one complete native
  v3 creation with the same domain set, tenant, profile use, algorithms, RSA
  size, and feedback route. It validates all unchanged source records and
  exactly the new disabled/off/strict profiles, reuses their stored keys, and
  never stages a replacement. An already-current candidate can finish its
  optional new-selector DNS publication. Dry-run validates without randomness,
  TSIG access, or writes. Native authorities and `rotation_enabled: true` are
  required; activation remains a separate DNS-verified operation. See the
  [exact recovery contract](docs/specs/DKIM2-ROTATION.md#commands-and-authorization)
  and [source qualification](docs/CREATE-RECOVERY-QUALIFICATION-2026-09.md).
- `--active --domain ... --selectorname ...` requires a fresh exact DNS proof
  before publishing an enabled profile and policy.
- `--testkey` requires exactly one logical TXT RR whose algorithm and public
  key match the LDAP credential exactly.
- `--print-dns` emits DNS-04-compatible `v=DKIM1` records with RSA
  SubjectPublicKeyInfo, Ed25519 raw, P-384 uncompressed, or ML-DSA-44 raw public-key encoding. RSA proof accepts
  both canonical SPKI and PKCS#1 representations of the exact stored key.
- `--rotate --domain ... --update-dns` rotates exactly one active native
  binding with fresh keys for its current algorithm set. An explicit
  `--keytype` may extend that set and drops only a retired composite key, never
  RSA, Ed25519, P-384, or ML-DSA-44: `--keytype both` on an Ed25519-only binding adds
  RSA, `--keytype all` on a dual binding adds ML-DSA-44, and on a binding with
  a stored composite key either replaces it with fresh generatable keys,
  through the normal publication, proof, activation, and retirement
  lifecycle. To change every binding at once, use the global algorithm-set
  campaign `--auto --keytype <set> --update-dns` described below.
  `--prepare-only` stops after exact LDAP staging and readback, before TSIG or
  DNS access. `--resume-generation <G>` continues only the exact protected
  candidate already stored in LDAP and never generates replacement keys.
- `--auto --update-dns` is available only when `dkim2.rotation_enabled: true`.
  It resumes one pending candidate first or freezes every binding and rotates
  every due binding in one complete generation. The default age is 30 days.
  When no binding is due, it also reconciles every bounded active current DNS
  RRset from the immutable current LDAP generation. Exact records are read-only;
  an otherwise exact RSA or Ed25519 record may use RFC 6376's omitted `h=`
  default. Absent records are recreated under `NXRRSET`, while conflicts or
  uncertain results fail closed before retention. Before the first DNS write,
  every unique signing domain is resolved against the configured authoritative
  primary to its exact SOA-bearing update zone; delegated child names may use
  a proven enclosing parent zone. Missing, ambiguous, non-authoritative, or
  malformed SOA evidence stops the complete campaign before publication. Fresh
  authoritative and recursive proof is required, no generation is created or
  activated, and the outcome is `reconciled` only when this invocation created
  at least one RRset; otherwise it remains `idle`. After activation or an
  idle/reconciled run it
  applies the configured bounded v3 retention policy; current, staging,
  malformed, legacy, and rollback-reserve generations are never deleted.
  Automatic LDAP access uses distinct snapshot, staging, activation, and purge
  identities. A canonical
  owner-only journal resumes the exact purge plan after partial leaf-first
  deletion or restart.
- `--auto --keytype <set> --update-dns` is the operator-run global
  algorithm-set campaign (`<set>` is `four`, `nistp384`, `nistp384+mldsa44`, `all`, `both`, `rsa`, or `ed25519`). It rotates
  every active native binding (`originator`, `delivery_status`,
  `ordinary_transit`), due or not, into fresh keys of exactly the requested set
  in one generation, through the same staging, TSIG publication, proof,
  activation, and retention path. The set must keep every current RSA,
  Ed25519, P-384, and ML-DSA-44 algorithm of every binding; a request that would
  drop one fails closed before randomness or any write.
  `--auto --keytype all --update-dns --yes` is the ML-DSA-44 extension
  campaign. The only algorithm a campaign drops is the retired
  `mldsa44-ed25519-sha512`, so `--auto --keytype both --update-dns --yes`
  (or `all`) is the one-time removal campaign for composite-carrying
  generations. Once every binding already carries
  exactly the requested set, the campaign is idle and behaves like an idle
  `--auto` run, so a rerun after the removal is a normal no-op. An interrupted
  campaign resumes with the same command or through the daily `--auto`; with
  `--keytype`, the stored candidate must be exactly that set for every
  binding. `--dry-run` plans it without writes. The daily `--auto` without
  `--keytype` never adds or drops an algorithm and keeps rotating only due
  bindings with their current sets.
- `--observe --domain ...` reports the bounded LDAP/DNS lifecycle phase for
  exactly one native binding without performing a write or opening TSIG
  material.
- `--domain-policy strict|none|show --domain ...` manages the Draft-09
  Section 3.8 Domain Policy Record `_domainkey.<domain>. TXT "v=DKIM1; f=strict"`
  in DNS only; it never reads or writes LDAP. `strict` publishes the managed
  record, `none` withdraws only that exact record, and `show` reports the
  authoritative and recursive state without TSIG. `strict` and `none` require
  `--update-dns` plus `--yes`, `--interactive`, or `--dry-run`; `show` rejects
  all three. Foreign or ambiguous `v=DKIM1` records at the owner are never
  changed and stop the run before any write; other TXT records there are
  preserved. See [the formal specification](docs/specs/DKIM2-DOMAIN-POLICY.md).
- `--retire-generation <G-old> --domain ... --update-dns` removes only the
  exact predecessor TXT values after the minimum overlap and all seven external
  operator attestations have been revalidated. Partial progress continues only
  through `--resume-retirement`.
- `--rollback-from-generation <G-source> --domain ... --update-dns` rebases
  retained approved content and protected key material into a new generation
  higher than every retained root. It never moves `cn=current` backward and
  continues a staged rebase only with `--resume-generation <G-new>`.

`--delete`, `--force-delete`, `--age`, `--add-missing`, `--add-new`, and
CNAME-oriented behavior remain unsupported in DKIM2 mode and fail before LDAP
or DNS writes. Automatic DNS retirement, pointer rollback, and implicit
rollback remain unavailable. Automatic LDAP deletion is limited to the strict
configured v3 retention contract.

DKIM2 creation first publishes an inactive LDAP generation. An optional DNS
update follows that successful publication. Activation always performs a new
DNS lookup, and a failed proof leaves the previous current generation active.
DNS writes retain the complete-TSIG and signed-success requirements. Rotation
creates an absent TXT RRset under `NXRRSET`; retirement deletes only an exact
old TXT value under a value-aware prerequisite. Fresh authoritative and
recursive proof uses separate, normalized `host:port` endpoints. A conflict,
ambiguous answer, or uncertain result fails closed.

`--dry-run` validates and plans without LDAP or DNS writes and without opening
the TSIG key. A later non-resume apply creates new random keys; dry-run output
is not a reusable key plan. Only `--resume-generation` reuses the protected key
material of an already staged LDAP candidate. Lifecycle, status, error,
dry-run, JSON, verbose, and metrics output never includes private DER, public
SPKI, DNS key payloads, raw handles, LDAP DNs, configured endpoints, bind
values, or TSIG material. The existing explicit `--print-dns` command is the
sole public-DNS-payload output path.

Automatic eligibility is based on the earliest retained root
`createTimestamp` for each exact current selector, algorithm, public-SPKI, and
handle lineage. The timestamp must be a single canonical UTC generalized time.
Incomplete, truncated, ambiguous, malformed, or excessively future-dated
history makes eligibility unknown and prevents a write. `modifyTimestamp` and
profile validity are not key age.

Bounded observation derives closed state from LDAP and DNS rather than a local
journal. It can distinguish idle, staged, DNS pending or conflict,
committed-but-unreachable, activated, observing, and retire-eligible states
using only generation, phase, domain, selector, and algorithm facts. These
source-code contracts do not assert that a deployment, runtime reload, queue
drain, signature switchover, external verification, or backup has occurred.

The exact retirement invocation is intentionally explicit:

```bash
opendkim-manage --mode dkim2 --retire-generation 7 \
  --domain tenant.example.test --update-dns \
  --attest-runtime-reload --attest-readiness --attest-queues \
  --attest-emitted-signatures --attest-external-verification \
  --attest-backup --attest-rollback-authority --yes
```

All seven attestations are boolean flags. After partial or response-uncertain
deletion, the only continuation is the same authorized command with
`--resume-retirement`. The program rechecks every precondition and never
recreates an old value that authoritative DNS proves absent.

The Domain Policy Record is applied explicitly per domain:

```bash
opendkim-manage --mode dkim2 --domain-policy strict \
  --domain example.test --domain other.example.test --update-dns --dry-run
opendkim-manage --mode dkim2 --domain-policy show --domain example.test
```

Before `strict` the command prints an advisory: `f=strict` removes the upward
Authentic From match for exactly that domain, so Draft-09 verifiers fail mail
whose From domain is that domain when its only DKIM2 signatures use a
subdomain `d=` (`from_subdomain_forbidden`). The tool cannot see every
signer, including third-party senders on subdomains; confirm that none relies
on the upward match before publishing. Every domain is resolved and
classified before the first write. Each write is one TSIG-signed update
guarded by the exact observed TXT RRset, keeps the observed TXT TTL, and is
followed by a fresh authoritative readback; it is never retried. `strict` is
then proven on the authoritative and recursive channels, while `none` only
reports the recursive state. Rerunning the same command converges.

There is no automatic conversion from legacy OpenDKIM objects. Tenant,
profile use, rollout, identity, validity, and immutable history are never
inferred from legacy attributes. Use the separate DKIM2 bootstrap or migration
tooling for imports; this application creates new native DKIM2 key material.

### Post-quantum ML-DSA-44

DKIM2 mode generates pure FIPS 204 ML-DSA-44 credentials with the algorithm
identifier `mldsa44`. They are available through `four`, `nistp384+mldsa44`, and `--keytype all` (or
`global.keytype: all`), which selects `rsa-sha256`, `ed25519-sha256`, and
`mldsa44` together; there is no ML-DSA-only key type, so every binding keeps
classical signatures for verifiers without ML-DSA support. Legacy OpenDKIM
mode rejects `all` before any LDAP connection.

The stored and published encodings are:

- LDAP private material: unencrypted seed-only PKCS#8 DER, exactly as Go's
  `crypto/x509.MarshalPKCS8PrivateKey(*mldsa.PrivateKey)` produces it
  (OID 2.16.840.1.101.3.4.3.17, a 32-byte seed in a `[0] IMPLICIT` octet
  string). Expanded-key or seed-plus-expanded forms, the all-zero seed, other
  ML-DSA parameter sets, and any non-canonical DER are rejected.
- LDAP public material: the PKIX SubjectPublicKeyInfo DER (1334 bytes), like
  every other algorithm; the private seed must derive exactly this key.
- DNS: `v=DKIM1; k=mldsa44; p=<base64 of the raw 1312-byte public key>`
  without `h=`. The 1752-character `p=` value is split into TXT strings of at
  most 254 characters like every other record; proof, presence checks, and
  retirement reject an `h=` tag on an ML-DSA-44 record.

Selectors keep the existing opaque `dkim2-<24 hex>` scheme for every
algorithm. They carry no algorithm marker; the algorithm is bound by the
LDAP credential and the DNS `k=` tag, and uniqueness is enforced across all
algorithms of a profile and across retained history. Signing, including the
DKIM2 context string, is performed by the DKIM2 signer, not by this program.

To add ML-DSA-44 to every active binding at once, run the extension campaign:

```text
--mode dkim2 --auto --keytype all --update-dns --dry-run
--mode dkim2 --auto --keytype all --update-dns --yes
```

It rotates every active native binding into fresh RSA, Ed25519, and
ML-DSA-44 keys in one generation through the normal staging, TSIG, proof,
activation, and retention path; a rerun is idle, and an interrupted campaign
resumes with the same command or through the daily `--auto`. Afterwards the
daily `--auto` rotates due bindings with all three algorithms, and any
`--keytype` that would drop ML-DSA-44 fails closed. Deploy a DKIM2 signer
that understands `mldsa44` before running the campaign.

### Retired post-quantum composite

`v1.0.0-beta.12` and `beta.13` could generate and publish the composite
`mldsa44-ed25519-sha512`. The DKIM2 post-quantum construction is not settled
yet, so the composite is retired: it can no longer be created, requested,
rotated into, or newly published, and `--keytype composite` and
`--keytype all` were removed in `beta.14`. `composite` still fails at option
or configuration parsing. `all` was reintroduced afterwards with a different
meaning: RSA, Ed25519, and pure ML-DSA-44 (see
[Post-quantum ML-DSA-44](#post-quantum-ml-dsa-44)); it never selects the
composite again. Run the removal campaign below before deploying a DKIM2
signer release that no longer understands the composite.

Composite credentials stored by those prereleases stay readable as a
transitional exception, so the generation that holds them can still be loaded,
observed, reconciled, retired, and replaced. Their private material remains
the id-MLDSA44-Ed25519-SHA512 PKCS#8 encoding (OID 1.3.6.1.5.5.7.6.39) of the
ML-DSA-44 seed followed by the Ed25519 seed, and their records stay
`v=DKIM1; k=mldsa44-ed25519-sha512; p=...` without `h=`. To migrate, run the
removal campaign once:

```text
--mode dkim2 --auto --keytype both --update-dns --dry-run
--mode dkim2 --auto --keytype both --update-dns --yes
```

It rebuilds every active native binding into a successor with fresh RSA and
Ed25519 keys only (see `--auto --keytype` above). Use `--keytype all` instead
to replace the composite with fresh RSA, Ed25519, and pure ML-DSA-44 keys in
the same single campaign. The composite TXT records of
the replaced generation stay published like every other predecessor record:
they are never deleted by the campaign and leave DNS only through the normal
value-aware retirement path. Until that campaign has run, the daily `--auto`
keeps working on the composite generation, but a binding that becomes due
while it still holds a composite key blocks the daily campaign with an error
that points to the removal campaign, because the retired key cannot be
regenerated. `--rotate --domain ...` likewise requires `--keytype both` or
`all` for such a binding.

`dkim2.max_attribute_bytes` keeps its minimum of 2048: retained generations
may still hold the 1365-byte composite SPKI, and a smaller bound would make
them unreadable and block their replacement, observation, and retention.

## Usage

```bash
opendkim-manage --help
```

Primary commands are mutually exclusive:

- `--list`
- `--create`
- `--delete`
- `--rotate`
- `--add-missing`
- `--add-new`
- `--print-dns`
- `--auto`
- `--observe`
- `--domain-policy strict|none|show`
- `--retire-generation <G>`
- `--rollback-from-generation <G>`

The exact command subset available in `dkim2` mode is documented under
[Operating modes](#operating-modes). Unsupported lifecycle commands fail
closed rather than being mapped onto immutable generations.

Common options include:

- `--mode` (`opendkim` or `dkim2`)
- `--domain` / `-D`
- `--selectorname` / `-s`
- `--keytype` (`both`, `rsa`, or `ed25519`; DKIM2 mode also `all` for RSA,
  Ed25519, and ML-DSA-44)
- `--update-dns`
- `--prepare-only`
- `--resume-generation <G>`
- `--resume-retirement`
- `--dry-run`
- `--yes`
- `--interactive`
- `--verbose`
- `--debug`

## Security behavior

- SASL `EXTERNAL` is supported directly.
- Other SASL mechanisms are rejected without a simple-bind fallback.
- LDAP must use LDAPS or StartTLS unless `ldap.allow_insecure: true` enables a
  deliberate legacy exception.
- `ldap.ciphers` and `ldap.authz_id` are rejected until implemented.
- DNS writes require a complete TSIG key-name/key-file pair and a signed
  success response.

## Project layout

- `internal/config`: configuration loading and strict validation
- `internal/ldapstore`: LDAP client and tree model
- `internal/dnsupdate`: dynamic DNS updates and TXT formatting
- `internal/dkim`: RSA/ED25519 key generation and public-key derivation
- `internal/dkim2model`: immutable DKIM2 generations, including RSA, Ed25519,
  and ML-DSA-44 key custody
- `internal/selector`: selector parsing and DNS record-name validation
- `internal/app`: command orchestration and lifecycle logic
- `internal/cli`: flag parsing and command validation

Development, commit, and release requirements are defined in
[`AGENTS.md`](AGENTS.md) and [`POLICY.md`](POLICY.md).

## License

Copyright (c) 2026 Christian Rößner. Released under the [MIT License](LICENSE).

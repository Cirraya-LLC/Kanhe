# Kanhe

**Certificates and records anyone can verify independently.**

Kanhe was called CexChain until November 2026; the repository's old addresses lead here.

**Certificates, checked with a scan.** A school, a training centre, an employer, or a
laboratory issues diplomas, transcripts, proofs of employment, or test reports from a table,
each with a QR code. Whoever receives one scans it and sees in seconds who issued it, when,
whether it was revoked or replaced since, and that nothing in it has changed, with only the
fields the issuer chose to print shown. No account, nothing to install, no phone call to
confirm; and the issuer needs nobody else to join anything. See [Certificates](#certificates).

**Underneath, a chain for anything.** Kanhe keeps a verifiable history of whatever you choose
to keep: a document, an approval, a membership, a debt, a step an AI agent took. You decide
what a thing is, the rules it follows, and whose agreement each step needs. Every step is
signed by the person, AI agent, or device that took it, and anyone can verify the whole
history offline, without trusting your database or any platform. It runs for one person on one
computer, and for organizations on servers and clusters, with ledgers that work with each
other's.

Like a spreadsheet, the chain knows nothing of what you keep in it: a certificate is a kind of
record you define in the console, and the [examples](examples/) show how other things are
built.

> **Alpha: pre-release software.** The protocol specification (revision v0.23) is a draft and may change,
> and so may interfaces and file formats; ledgers and evidence made with this version may need
> to be made again with a later one. The code has not been audited yet; see
> [Security](#security) for how to report a vulnerability and the known open items.
>
> The specification: [the protocol in prose](spec/README.md), [`spec/kanhe.cddl`](spec/kanhe.cddl); the contract language: [`spec/bo.md`](spec/bo.md). What is not built yet: [Known limits](#known-limits).

[**Illustrated operator’s guide**](examples/trust-workflow/README.md) ·
[**Watch the two-minute demonstration**](examples/trust-workflow/media/tour.gif) ·
[**Try it offline**](examples/trust-workflow/tour.html)

Follow a report from one witness to two, review an AI agent’s proposed change of
account, and check which entries a backup would recover. The guide includes a
disposable practice ledger, real application screens and the commands to repeat
each check. For interactive playback, open `examples/trust-workflow/tour.html`
from a local checkout.

![Three decisions for a recipient. An intact proof can lack a second witness. Even with both witnesses, someone must still check authority to act.](examples/trust-workflow/media/accepting.svg)

## What is here

Four parts, each a program, and each its own directory:

| Part | Program | What it is |
|---|---|---|
| [The chain](chain/README.md) | `kanhe` | The protocol and everything that keeps, serves, and verifies a ledger: records, actors and delegations, contracts, witnesses, evidence, servers, replicas, clusters, and other organizations' ledgers |
| [The Bo language](bo/README.md) | `bo` | The language contracts are written in, and its compiler: it builds contracts, writes their contract text in three languages, runs their tests, and rebuilds deployed ones from their source |
| [The web console](apps/console/README.md) | `kanhe-console` | A ledger in a browser, for a person or a company: setup, documents, rules, things, parties, people, each statement approved with a passkey |
| [The search index](apps/index/README.md) | `kanhe-index` | Searches and reports over a ledger, from an index kept beside it |

The chain runs a contract's code and keeps its source, whatever the language.
Bo uses only the chain's verification layer. The index reads the chain, and
the console brings the programs together. The build checks this direction.
All four share the [specification](spec/README.md), [test vectors](testvectors/),
[examples](examples/), tests and tools. A [second verifier](verifiers/python/README.md)
implements the specification independently in Python.

For maintenance, [find the code and its tests](CONTRIBUTING.md#find-the-code-and-its-tests)
or [trace one handover](apps/console/README.md#trace-an-accepted-handover).
The [operations guide](deploy/README.md) covers taking over a node, monitoring,
upgrades and rehearsing a restore.

For day-to-day teamwork, [plan an open day](apps/console/README.md#projects).
Assign tasks, connect dependencies, check a seven-day schedule across projects,
discuss a change and hand work over. Shared plans are editable console data.
Open a linked case or document separately to act on the ledger.

To try a signed team workflow, follow [one purchase in the console](examples/procure-to-pay/README.md#run-a-case-in-the-console)
from a short delivery to a reconciled receipt. The [web and desktop work queue](apps/console/README.md#cases)
opens the same signed case for each person. The example simulates settlement locally.

## Why

- Documents, photos, approvals, and promises move between people and organizations as files,
  scans, stamps, and messages. Checking them is slow, and disputes are hard to settle.
- AI makes forgery nearly free, and AI agents increasingly act for people and companies.
  Looking genuine no longer proves anything; cryptographic provenance does. And when an agent
  acts, someone must be able to show who authorized it and who answers for it.

## How it works

- **Things you define.** A *record* is a document of a type you name, such as
  `example.org.photo/1`: its fields stay private until you disclose them (the ledger keeps
  salted commitments), its files are committed by hash, and it can be endorsed in any role
  and revoked. Anything that follows rules is an *instance* of a *contract* you write in
  [Bo](#the-bo-language), whose keywords read as English, Traditional Chinese, or Simplified
  Chinese: its fields and states, the actions on it, who may take each, whose consent each
  needs, what must hold (a passkey in person above an amount, say), and what happens as time
  passes.
- **Consent where each party keeps its own ledger.** A step that concerns another party waits
  for that party's consent, given on its own ledger and naming that one step. There is no
  shared database and no platform in the middle.
- **Evidence anyone can check.** One file proves a record's or an instance's complete history:
  who did what, under whose authority, which fields were disclosed, and, for an instance,
  every contract call run again. It verifies offline, on the command line or in a
  self-contained browser page that uploads nothing.
- **Witnesses.** Independent parties (a friend, a partner, an auditor) cosign a ledger's
  checkpoints only if its history extends what they saw before, so nobody can rewrite or fork
  their own history unseen.
- **Accountable people, AI agents, and devices.** Every action names who took it and under
  whose delegation. A person's action carries proof of presence (a passkey, or a USB key and
  its PIN); anything without it is attributed to a machine. AI agents act through MCP with
  their own keys and delegations, their model recorded, and a person accountable for them.
- **Approvals and guardians.** A delegation can require k of up to 16 named people to approve
  every statement made under it, each in person and within a set time; a contract action can
  require approvals too (`requires 2 approvals by directors in person within 7 days`). The
  organization's own key can be guarded by k of n people, so a stolen root key alone registers
  nothing. Each approval is the approver's own signature over the exact statement, kept in the
  log beside it, and shown in the evidence.
- **Requests and executors.** Contracts decide; they never act on the outside world. A call may
  ask for work outside the ledger (send a notice, call another system): a *request*, which an
  executor (a device or an AI agent with a narrow delegation) or a person answers with a signed
  call: done, failed, or expired. Every request and answer is in the instance's evidence. A
  *keeper* inside the server fires contracts' time rules when they are due and expires
  overdue requests. `executor run` carries requests out through connectors (a webhook, a
  command, or any program that speaks the connector protocol) and answers them, acting only on
  requests it has verified in the signed log.

## Who it is for

- **One person, on one computer.** A ledger is a directory; keys are encrypted files, with a
  passkey or a USB key for proof of presence; evidence is a file you hand over. You use it
  from the command line or from a local web console (`kanhe-console`); each release has
  packages for Linux (deb, rpm, tar) and macOS (pkg, tar).
- **An organization.** Staff, AI agents, and devices act with rights the organization's root
  key delegates, which can only narrow. `kanhe serve` runs a ledger over HTTP with API
  tokens; replicas, backups, and Raft clusters keep it available; a Docker image runs it.
- **Several parties.** Each keeps its own ledger. They pin each other's ledgers, ask for and
  grant access to records, consent to each other's contract calls, and witness each other's
  checkpoints. A shared registry and governance for larger federations is planned.

## Design principles

- **Verifiable, not just "on chain."**
  - Tamper-evident history: a Merkle log with inclusion and consistency proofs.
  - Non-repudiation: every action is signed.
  - Independent verification: any third party can check a record without trusting its issuer's database.
- **Sovereign first.**
  - A single person or organization gets value on day one.
  - External witnesses co-sign checkpoints, so history can be neither rewritten nor forked.
  - Ledgers work together without a platform between them.
- **Documents stay off-chain.** The ledger holds salted commitments, signatures, state transitions, grants, and access records. Content is encrypted and stored separately.
- **Generic by design.** The protocol knows records, contracts, consents, access, witnesses, and evidence, nothing of any industry. What a thing is, its users define.
- **People and AI agents are first-class actors.**
  - Every action records who acted and under whose delegated authority.
  - Delegated scope can only narrow.
  - Human actions carry proof of presence. An action without it is attributed to a machine.
- **Crypto agility.** These algorithm families can coexist in one ledger, chosen per signature:
  - international algorithms (Ed25519 and ECDSA P-256 signatures, SHA-2 hashes)
  - Chinese national standards (SM2 signatures, SM3 hashes)
  - post-quantum signatures (ML-DSA) and optional ML-KEM-768 storage protection
- **Built on open standards.** Deterministic CBOR (RFC 8949), COSE signatures (RFC 9052), Merkle
  trees and proofs as in RFC 9162, C2SP's witness protocols (tlog-witness, tlog-cosignature) for
  [open witness networks](#open-witness-networks), RFC 3161 time stamps, WebAuthn passkeys,
  PKCS #11 tokens, MCP for AI agents, and, for [certificates in wallets](#in-a-digital-wallet),
  W3C Verifiable Credentials 2.0 secured with JOSE, Bitstring Status List, and did:web.
- **Deterministic core.** No floating point, no unordered iteration, and injected time and randomness. This makes deterministic simulation testing possible.

## Installing

Packages are built by the Release workflow on a version tag, with their SHA-256 sums, and by
hand with `tools/package/linux.sh` (in the `gcc:16-trixie` image) and `tools/package/macos.sh`.
On Linux there are two, each a tarball, a `.deb`, and an `.rpm`:

- **`kanhe`**, what a server needs: the `kanhe` and `kanhe-index` programs, and a ledger
  server unit for companies (`kanhe.service`, not enabled; its options in
  `/etc/kanhe/serve.env`).
- **`kanhe-console`**, which needs `kanhe` of the same version: the `kanhe-console` and
  `bo` programs, a menu entry for the console, and a unit for a company's console
  (`kanhe-console.service`, not enabled, instead of `kanhe.service`; its options in
  `/etc/kanhe/console.env`).

On macOS, a `.pkg` installs all four programs in `/usr/local/bin` and the Kanhe launcher in
Applications. On either desktop, open **Kanhe** to start the local console in your browser.
See [On the desktop](apps/console/README.md#on-the-desktop) for a separate window.

Every program comes with its shell completion. Removing a package keeps every ledger,
console, and backup. Get newer packages through the platform's package manager or the
releases page. To build from source, see [Building](#building).

For builds from this checkout, the release workflow compares four browser files
from two separate jobs before packaging. See [how to rebuild and compare](tools/wasm/README.md),
[how to verify signed builder reports](examples/verify-build/README.md) and
[what the previous-release test exercises](tools/compat/README.md).

`SHA256SUMS` in each release lists every file's SHA-256. From 0.0.3 on, each file also carries
signed build provenance: `gh attestation verify FILE --repo Cirraya-LLC/Kanhe` checks that the
Release workflow built it from the tagged commit.

## Certificates

An issuer defines a kind of certificate once, issues a whole table of them, and prints each with
its QR code. Scanning the code fetches the certificate's evidence from the issuer's own server,
as it is then (revoked or replaced included), and the [browser verifier](#browser-verifier)
checks it on the spot and shows the outcome first, in English or in Simplified or Traditional
Chinese. The printed fields are disclosed; the others stay sealed. A ledger of the issuer's own
(see the [quick start](#quick-start)) and the console are all it takes:

```sh
kanhe-console kind add diploma.json      # its fields, and "printed": ["name", "degree", "year"]
kanhe-console certificate allow example.org.diploma/1    # the console's machine may issue them
kanhe-console certificate issue example.org.diploma/1 --csv class-of-2026.csv \
    --machine --out issued.csv --url https://ledger.example.com
kanhe-console certificate print --type example.org.diploma/1 --out pages \
    --url https://ledger.example.com --language zh-Hant
```

The console's Certificates screen does the same in a browser, a batch approved with one passkey
tap. The details, and `certificate list`, `show`, and `withdraw`: [the console's
README](apps/console/README.md).

### In a digital wallet

A certificate can also be handed over as a **W3C Verifiable Credential** (VCDM 2.0, secured with
JOSE: `application/vc+jwt`), for a wallet to hold and any standard verifier to check: the
signature, the issuer (a `did:web` of your server's address), and a Bitstring Status List for
revocation. It claims exactly the fields the certificate's address discloses. What a credential
alone cannot show, Kanhe adds: the credential key that signs it is a device on your ledger, and
it endorses each record it issues, so the ledger's witnessed history shows every credential
issued, by which key, and when, and its status list is computed from the ledger, where a
revocation cannot be hidden.

```sh
kanhe credential key add Credentials --key-out credentials.key --as root.key
kanhe serve --log-key log.key --credential-key credentials.key \
    --credential-url https://ledger.example.com      # its DID document and status lists, to anyone
kanhe credential issue TOKEN --as credentials.key --url https://ledger.example.com \
    --name "Diploma in Nursing" --out diploma.jwt --log-key log.key
kanhe credential verify diploma.jwt --ledger-id LEDGER_ID   # the standard checks, then the record
```

`credential list`, `show`, `status`, `did-document`, `revoke`, and `key list`/`revoke` complete
it. On the console, an owner turns credentials on with two taps on the Certificates screen
(`kanhe-console credential allow`), and each valid certificate then downloads as a credential
(`kanhe-console certificate credential`). The [browser verifier](#browser-verifier) checks a
credential file too, fetching its record's evidence from the address it names. The profile, with
its test vectors: [spec/credentials.md](spec/credentials.md); the independent Python verifier
checks credentials as well.

## Quick start

A ledger of your own, and a photo registered on it as a record of a type you name:

```sh
# Private keys are encrypted (PKCS #8, scrypt + AES-256). Passphrases come from
# a prompt, --passphrase-file, or $KANHE_PASSPHRASE.
kanhe key generate --out root.key
kanhe key generate --out log.key
export KANHE_LEDGER=./ledger
kanhe init --name "Alice" --root-key root.key --log-key log.key

# The root key registers who acts: you with an everyday key (keep the root key
# offline), and in an organization its staff, AI agents, and devices.
kanhe key generate --out alice.key && kanhe key public alice.key --out alice.pub
kanhe actor add --as root.key --kind person --name "Alice" --key alice.pub
kanhe delegation grant --as root.key --to <alice-id> \
    --allow record-register,record-endorse --record-types example.org.photo/1 --days 30

# Register the photo; field values stay private until disclosed.
kanhe record issue --as alice.key --type example.org.photo/1 \
    --field place="Victoria Harbour" --field taken=2026-10-16 --attach photo.jpg
kanhe record history <record-id>

# Checkpoint, export evidence with one field disclosed, and verify it anywhere.
kanhe checkpoint create --log-key log.key
kanhe export <record-id> --log-key log.key --disclose taken --with-attachments --out evidence.cbor
kanhe verify evidence.cbor --ledger-id <ledger-id> --attachment photo.jpg=photo.jpg
```

The verification report shows every event in the record's history, who performed it (person or
AI agent, with the agent's model and accountable person), under whose delegation, which fields
were disclosed, and whether attachments match.

The ledger holds only an attachment's salted commitment, so the photo itself stays with you. Add
`--keep-files` to keep it with the record too, sealed to the ledger's vault key (16 MiB a file at
most): `record file get <record-id> photo.jpg --out photo.jpg` opens it, checked against the
record, and backups include it.

**New versions.** When a document changes (a form, a policy, a price list), issue the new one with
`--supersedes <old-record-id>`. The old record stays as it was, but shows as superseded in
`record show` and `record list` (`--current` leaves it out), `record versions` lists the chain
oldest first, and the old record's evidence tells whoever verifies it that a newer version replaced
it, when, and by whom, so nobody keeps working from an outdated copy. A record is superseded once,
and a delegation must cover the old record's type as well as the new one's.

**History through a checkpoint.** Before each checkpoint, the ledger appends to its
own log a signed commitment (a sparse Merkle root) to the complete history of every actor,
delegation, and record. A bundle proves the history of the record and of everyone involved against
that commitment. A complete proof cannot omit a revocation covered by that
commitment. Replaying the log checks the commitment itself. A saved bundle
cannot show later changes beyond its checkpoint. Confirm freshness separately.

### A first contract

A record has one lifecycle: registered, endorsed, revoked. A thing with rules of its own is an
instance of a contract. Lending a camera, in Bo:

```
contract Lending
parties owner

thing Item
  name text
  holder owner

can lend to counterparty by owner
  active -> lent
  holder = counterparty
can bring_back by holder
  lent -> active
  holder = owner
```

The owner lends to whoever each call names, who must consent on their own ledger; only the
holder brings it back; and while it is lent, the contract refuses another loan. The same source,
with its tests, is [`examples/lending/lending.bo`](examples/lending/lending.bo). Deploy it and
register a camera (with the `bo` program, [below](#the-bo-language)):

```sh
bo test lending.bo           # the tests the contract carries
bo explain lending.bo        # the contract text the parties read, in English or Chinese
bo build lending.bo --out lending.boc
kanhe contract deploy lending.boc --as root.key
kanhe contract create <contract> create --as root.key \
    --args "{\"fields\": {\"name\": \"Camera X100\"}, \"parties\": {\"owner\": h'<ledger-id>'}}"
kanhe contract call <camera> lend --args "{\"counterparty\": h'<friend-ledger-id>'}" \
    --dry-run --as root.key           # the contract needs the friend's consent
```

[`examples/lending`](examples/lending/) runs the whole story with two people on one computer:
the friend checks the camera's evidence offline, consents on his own ledger, and brings it
back, and anyone verifies the history.

## Command line

The `kanhe` tool controls every part of a ledger:

| Area | Commands |
|---|---|
| Keys | `key generate`, `key show`, `key public`, `key passphrase` |
| Ledger | `init`, `status`, `audit`, `log list`, `log show`, `log export`, `ledger keys`, `ledger genesis`, `ledger rotate-log-key`, `ledger rotate-root-key`, `ledger long-term`, `ledger snapshot create\|show\|remove` |
| Actors | `actor add`, `actor list`, `actor show`, `actor revoke`, `actor rotate-key`, `actor set-presence`, `presence enroll` |
| Delegations | `delegation grant`, `delegation list`, `delegation show`, `delegation revoke` |
| Approvals | `approval list`, `approval show`, `approval give`, `approval submit`, `approval withdraw`; `--for-approval` on every command that signs; `delegation grant --approvals`; `ledger guardians set\|show\|remove` |
| Records | `record issue`, `record list`, `record show`, `record history`, `record versions`, `record fields`, `record file list\|get\|add\|remove`, `record source list\|prove\|forget`, `record openings export\|show`, `record endorse`, `record transition`, `record revoke`, `record types`, `record publish`, `record published`, `record unpublish` |
| Scripts | `script approve`, `script list`, `script show`, `script check`, `script revoke`, `record recompute` |
| Claims | `claim issue`, `claim list`, `claim show`, `claim revoke` |
| Credentials | `credential key add\|list\|revoke`, `credential issue`, `credential list`, `credential show`, `credential revoke`, `credential status`, `credential did-document`, `credential verify` |
| Trust nodes | `trust member add\|list\|show\|suspend\|resume\|end\|revoke` (a trust node's), `trust node add\|list\|remove\|fetch`, `trust archive add\|list\|remove\|check` (a member's) |
| Proofs | `checkpoint create`, `checkpoint list`, `checkpoint show`, `checkpoint cosign-request`, `checkpoint add-cosignature`, `checkpoint timestamp`, `checkpoint add-timestamp`, `checkpoint timestamps`, `checkpoint note`, `checkpoint network-cosign`, `checkpoint network-cosignatures`, `proof inclusion`, `proof consistency`, `proof state`, `receipt` |
| Witnesses | `witness add-log`, `witness cosign`, `witness status`, `witness remove-log`; `witness register`, `witness registered`, `witness unregister` (public witnesses, and open networks' with `--vkey`); `witness network-entry` |
| Evidence | `export`, `verify`, `evidence renew`, `evidence prove`, `evidence proof list\|remove`, `inspect`, `qr` |
| Vault | `vault status`, `vault keygen`, `vault rekey` |
| AI agents | `mcp` |
| Server | `serve`, `token create`, `token list`, `token show`, `token revoke` |
| Clusters | `cluster init`, `cluster join`, `cluster add`, `cluster status`, `cluster remove`, `cluster step-down` |
| Replicas | `replica init`, `replica sync`, `replica status`, `replica promote` |
| Archives | `archive config`, `archive add`, `archive list`, `archive show`, `archive sync`, `archive attest`, `archive remove` |
| Backups | `backup create`, `backup verify`, `backup restore` |
| Relays | `relay key init`, `relay use`, `relay show`, `relay stop`; `serve --relay-dir`, `serve --relay-key` |
| Other organizations | `peer invite`, `peer accept`, `peer add`, `peer list`, `peer show`, `peer remove`, `access request`, `access send`, `access inbox`, `access dismiss`, `access grant`, `access answer`, `access fetch`, `access accept`, `access receipt`, `access list` |
| Contracts | `contract deploy`, `contract show`, `contract list`, `contract retire`, `contract create`, `contract call`, `contract instance`, `contract instances`, `contract evidence`, `contract proposal`, `contract file show`, `contract propose`, `contract pending`, `contract consent`, `contract withdraw`, `contract send`, `contract fetch`, `contract verify`, `contract export` |
| Requests | `request list`, `request show`, `request answer`, `request cancel`, `request wait` |
| Executors | `executor add`, `executor list`, `executor show`, `executor revoke`, `executor run`, `executor check`, `executor connector add\|list\|show\|remove`, `executor secret set\|list\|remove`, `executor journal list\|show`; `connector webhook`, `connector command` |
| Keepers | `keeper add`, `keeper list`, `keeper show`, `keeper revoke`, `keeper due`, `keeper run`; `serve --keeper-key` |

The other programs have their own: `bo` the [Bo language's](bo/README.md), `kanhe-console`
the [web console's](apps/console/README.md), and `kanhe-index` the
[search index's](apps/index/README.md). In all four:

- Every command takes `--help`, and `--json` for scripting.
- `kanhe help --json` describes every command and option in machine-readable form.
- `source <(kanhe completion bash)` (or `zsh`) enables tab completion.
- IDs can be shortened to any unique prefix of 8 or more hex digits.
- Exit codes: 0 for success, 1 for a usage error, 2 for a failure, and 3 when evidence or a ledger fails verification.

### The vault

The vault seals private fields, their salts and kept attachments to the ledger's vault key.
Anyone allowed to issue records can add to it. Opening the data requires the private key.
Each sealed file is bound to its ledger and record. Keep the private key off the host with
`vault keygen` and `init --vault-public-key` if the host should only write records.

For new ledgers, `kanhe init --vault-kem ml-kem-768` uses ML-KEM-768 and AES-256-GCM.
The standalone CLI still defaults to X25519 HPKE (RFC 9180). A new console with long-term
protection selected uses ML-KEM-768 for its private keys, vault and sealed backups, and
ML-DSA-65 for root, log and witness signatures. Upgrade every reader and writer first.
Older builds cannot open the [new storage format](spec/README.md#local-storage-formats).

For a **standalone vault**, stop writes, verify a backup and finish pending approvals.
The dry run checks every source item and tries the target encryption in memory. It uses
a temporary key unless you supply a public key. It writes no new vault or key. Some
OpenSSL builds cannot seal empty attachments with X25519. Use ML-KEM-768 in that case.

```sh
kanhe vault status --ledger DIR
kanhe vault rekey --ledger DIR --vault-kem ml-kem-768 --dry-run
kanhe vault rekey --ledger DIR --vault-kem ml-kem-768
```

Rekeying covers kept attachments and pending access request keys too. With a locally generated
key, Kanhe reopens the new key and checks every item. With `--new-public-key` the private key
is elsewhere, so verify a read there before retiring the old vault. A later rekey preserves
the algorithm unless you choose another. Protect the retained `vault.old-*` as carefully as
the original. Existing backups and copies keep their original protection.

For a **console-managed vault**, [restore a sealed backup to a new directory](apps/console/README.md#upgrade-storage)
so the key store, backup recipient and vault move together. Changing storage preserves signing
identities. If a signing key may have been exposed, rotate it separately.

## Proof of presence

A signature shows that a key was used, not that a person was there. Kanhe therefore attributes
actions to machines by default, and treats an action as a person's only when it carries proof of
presence: a WebAuthn assertion from the person's passkey (Touch ID, Windows Hello, a phone, or a
security key) that approves exactly that statement.

```sh
# The person: create a passkey; only its public data goes into the file.
kanhe presence enroll --out alice.passkey --name "Alice"
# The ledger's owner: register it. (A stolen signing key cannot enroll a thief's passkey.)
kanhe actor set-presence <alice-id> --as root.key --credential alice.passkey
# Require presence for what matters...
kanhe delegation grant --as root.key --to <alice-id> --allow record-endorse --require-presence
# ...and confirm with the passkey when acting.
kanhe record endorse <record-id> --as alice.key --role approver --presence
```

USB keys (UKey) and smart cards work too, through PKCS #11: the token's key signs the statement's
presence challenge after the person enters the PIN. Hardware keys may use any signature algorithm
Kanhe supports, SM2 included.

```sh
# Generate a key on the token and enroll it (or enroll a key the vendor's tools created).
kanhe key generate --pkcs11 "pkcs11:token=UKey;object=alice-presence?module-path=/path/to/vendor.so" \
    --alg esp256 --out alice-ukey.pub
kanhe presence enroll --pkcs11 "pkcs11:token=UKey;object=alice-presence?module-path=/path/to/vendor.so" \
    --label "Alice's UKey" --out alice.ukey
kanhe actor set-presence <alice-id> --as root.key --credential alice.ukey
# Confirm with the token when acting; the PIN comes from a prompt or $KANHE_PKCS11_PIN.
kanhe record endorse <record-id> --as alice.key --role approver \
    --presence-key "pkcs11:token=UKey;object=alice-presence?module-path=/path/to/vendor.so"
```

Every verification report shows, for each step a person took, whether they proved presence and
how (a passkey or a hardware key). The browser verifier shows it too.


## Approvals and guardians

Some statements should take more than one person. A delegation can require approvals: every
statement made under it, or under any delegation beneath it, then needs k of the named people to
approve it, each in person (a passkey with PIN or biometric, or a hardware key), within a window
of up to 30 days from when it was prepared. The one who prepares it counts if named.

```sh
# Purchase orders need 2 of 3 directors.
kanhe delegation grant --to <clerk-id> --allow record-register --approvals 2 \
    --approver <chan-id> --approver <lee-id> --approver <ho-id> --as root.key
# The clerk prepares one; it waits at the server instead of being registered.
kanhe record issue --type example.org.po/1 --field number=PO-2026-118 --field amount=250000 \
    --as clerk.key --server URL --for-approval --show-fields
# Each director checks it against the ledger and approves it on their own machine.
kanhe approval list --mine --as chan.key --server URL
kanhe approval give <statement-id> --as chan.key --presence --server URL
kanhe approval give <statement-id> --as lee.key --presence-key 'pkcs11:...' --server URL   # registered
```

For a replacement, `kanhe approval show FILE --compare-previous --vault-key KEY`
checks the previous fields against their commitment when the reviewer has the
required local data. Inspect the exact proposal, keep its full statement ID and
supply `--reviewed ID` to `kanhe approval give`. An ID mismatch stops signing.
The [two-reviewer exercise](examples/trust-workflow/README.md#2-review-a-replacement)
shows how to handle missing private values and a changed account.

Without a shared server, `--for-approval FILE` writes an approval file to pass along and
`approval submit` registers it. **Guardians** guard the organization itself: with
`kanhe ledger guardians set 2 --guardian <chan-id> --guardian <lee-id> --guardian <ho-id>`, every
statement the organization signs, its key rotations included, needs two of them, so a stolen
root key alone can neither register a record as the organization nor take the ledger over. A
change of guardians needs k of the current and k of the new ones.
## Keys on tokens and HSMs

Wherever a command takes a key file, it also takes an RFC 7512 PKCS #11 URI, so a ledger's root
key can stay in an HSM or on a USB key, and a person's signing key on a USB key. Keys generated with
`key generate --pkcs11` are marked sensitive and never leave the token. ESP256 and Ed25519 work
with any PKCS #11 module; SM2 needs the vendor's mechanism number in the URI
(`?x-sm2-mechanism=<hex>`), since SM2 is not part of the PKCS #11 standard. Every signature a
token returns is checked before it is used.

## Rotating a ledger's keys

A ledger's owner can replace its root key and the ledger's log key, for instance when a key is
retired or to move to post-quantum signatures (ML-DSA). Each rotation is a statement signed by
the root key in effect. The new log key signs every checkpoint, receipt, and state commitment
after the rotation; older checkpoints stay valid under the key that signed them. Evidence bundles
carry the rotations, and verifiers, witnesses, and replicas follow them.

```sh
kanhe ledger keys                                         # both histories, with log indices
kanhe ledger rotate-log-key --as root.key --new-key log2.key
kanhe checkpoint create --log-key log2.key                # the old key no longer checkpoints
kanhe ledger rotate-root-key --as root.key --new-key root2.key
# A server can hold both log keys across the switch.
kanhe serve --log-key log.key --log-key log2.key
```

## Recipient policies

A recipient can require a particular issuer, witnesses, time stamps, verified
membership, current status through the checkpoint and the original attachments.
The policy lives with the recipient. No ledger change or account is required.

```sh
kanhe trust policy create --name "Receiving" --ledger-id "$ISSUER_ID" \
    --witness north.pub --witness south.pub --min-witnesses 2 \
    --require-current --require-attachments --out receiving.kanhepolicy
kanhe trust policy show receiving.kanhepolicy --json
kanhe verify report.cbor --policy receiving.kanhepolicy --policy-sha256 "$PIN" \
    --attachment report.pdf=report.pdf --json
```

Confirm `PIN` with the policy owner. Use `kanhe trust policy list DIR` to
inspect the local inventory and `kanhe trust policy revoke FILE` to retire
one local file. Independent copies remain usable until their holders replace
them. For a one-off check, add `--preflight` to `kanhe verify` with direct
options instead of a policy file.

Read `preflight.evidence.status` and `preflight.policy.status` separately.
An intact report with one trusted signature can leave a two-witness policy
`unmet`. A changed attachment fails verification and leaves policy
`not_evaluated`. Both return exit 3. A passing check never grants permission
to act. See the [decision table and runnable inputs](examples/trust-workflow/README.md#1-receive-a-report)
for the CLI, browser, desktop, Python verifier and MCP.

## Witnesses

A ledger's operator could, in principle, rewrite its history or show different histories to
different parties. Witnesses make that detectable. A witness is an independent party, such as a
friend, a partner, an auditor, or a regulator. It remembers the last checkpoint it cosigned for each
ledger, and it cosigns a new one only if a consistency proof shows the new history extends the
old (the C2SP witness model).

```sh
# The operator, once: the genesis entry, which fixes the ledger id and its first keys.
kanhe ledger genesis --out genesis.entry
# The witness, once: follow the ledger, checked against the id learned from the operator.
# (From the genesis entry, the witness follows key rotations too.)
kanhe witness add-log --dir witness --genesis genesis.entry --ledger-id <ledger-id>
# The operator, after each checkpoint:
kanhe checkpoint cosign-request --witness witness.pub --out request.cbor
# The witness: check consistency, then cosign. A forked or rewritten ledger is refused.
kanhe witness cosign request.cbor --dir witness --key witness.key --out cosignature.cbor
# The operator: store it. Exported evidence now carries it.
kanhe checkpoint add-cosignature cosignature.cbor --witness witness.pub
# Anyone: require witnesses they trust.
kanhe verify evidence.cbor --witness witness.pub --min-witnesses 1
```

**Public witnesses.** A witness can also serve anyone who asks, with no token
(`serve --witness-public`, with quotas on ledgers, registrations per address and day, and
cosignatures per ledger). A ledger registers once, which proves it holds its log key; from then
on `serve` and the web console ask it to cosign every new checkpoint, and exports carry its
cosignatures. The witness learns the ledger id, its first keys, and each checkpoint's size, root,
and time; never statements, records, fields, parties, or files.

```sh
# The witness's operator: serve it, with TLS of its own (quotas see callers' addresses).
kanhe serve --listen 0.0.0.0:443 --tls-cert cert.pem --tls-key key.pem \
    --witness-dir witness --witness-key witness.key --witness-public --witness-name example
# Or behind a reverse proxy on the same host, which appends each caller's address to
# X-Forwarded-For: the quotas count that address, from loopback connections only.
kanhe serve --listen 127.0.0.1:8080 --witness-dir witness --witness-key witness.key \
    --witness-public --witness-name example --witness-trust-proxy
# A ledger: register with it, pinning the key its operator publishes.
kanhe witness register https://witness.example.org --witness-key witness.pub
kanhe witness registered            # what each witness cosigned
kanhe witness unregister example    # stop asking; what it cosigned stays valid
```

In the web console, Parties lists the public witnesses a ledger asks and adds one by its address
and key. A build can offer known witnesses (`-DKANHE_PUBLIC_WITNESSES=name|url|keyhex,...`);
none is used unless someone chooses it.

**Relays.** A ledger that no party reaches directly, such as a console on a laptop, is reached
through a relay: the server of a public witness that also keeps mailboxes (`serve --relay-dir`).
Its parties' requests wait there sealed to its relay key; its node fetches each, answers it with
its own API as if it had come directly (the peer token decides, as always), and sends the sealed
answer back. The relay learns who writes to whom, when, and how much; never what.

```sh
kanhe relay key init --out relay.key
kanhe relay use https://witness.example.org --relay-key relay.key --witness-key witness.pub
kanhe serve --log-key log.key --relay-key relay.key   # answers what waits at the relay
kanhe peer invite bank                                # the code carries the relay
kanhe access fetch --peer factory --request ID --out d.cbor --log-key log.key
```

Commands that reach a party take `--log-key` to reach it through its relay (what goes there is
signed). In the console, Parties offers "Be reached through" each public witness whose server runs
a relay; new invitation codes then carry it instead of a local address.

## Open witness networks

A SHA-256 ledger can also be witnessed by the witnesses of open transparency networks, such as
the [witness network](https://witness-network.org), that follow C2SP's specifications
([tlog-witness](https://c2sp.org/tlog-witness), [tlog-cosignature](https://c2sp.org/tlog-cosignature)).
They know nothing of Kanhe: they cosign its checkpoints as text notes under a name derived
from the ledger id, `cirraya.com/kanhe/<ledger id>`, each time checking that the new history
extends the one they cosigned before. Exports carry their cosignatures, and a verifier that trusts
a witness by its verifier key counts it as it counts its own witnesses.

```sh
# Once: a note key (Ed25519; keep and back it up as the log key: networks never update it),
# and the ledger's entry for the network's list of logs, to send to its maintainers yourself.
kanhe key generate --out note.key
kanhe witness network-entry --note-key note.key --contact "ops@example.org"
# The witnesses to ask, by the add-checkpoint URL and verifier key their about pages give.
kanhe witness register https://witness.example.org/add-checkpoint --vkey 'example.org/w+1a2b3c4d+B...'
# Ask now, or let the server ask after each new checkpoint (at most --network-interval apart).
kanhe checkpoint network-cosign --note-key note.key
kanhe serve --log-key log.key --note-key note.key --network-interval 3600
# Anyone: count them.
kanhe verify evidence.cbor --witness-vkey 'example.org/w+1a2b3c4d+B...' --min-witnesses 1
```

`checkpoint note` prints a checkpoint's note, and `checkpoint network-cosignatures` what the
witnesses cosigned. A witness that cosigned a longer history of the ledger than it has is reported
and not asked again: a fork, or a restore from an old backup. A network witness learns the ledger
id and each checkpoint's size and root; never statements, records, or parties. Networks list logs
by hand, and SM3 ledgers cannot join: their trees are not the RFC 6962 trees C2SP witnesses check.

## Time-stamp authorities

A checkpoint's time is the ledger's own word, and witnesses prove only that the ledger did not fork
or rewrite what they cosigned. A time-stamp authority (RFC 3161, such as a national time service or
a commercial one) gives an outsider a bound on *when*: it signs, at its own time, a digest of a
checkpoint, so whoever trusts it knows that everything the checkpoint covers existed by then.

```sh
kanhe checkpoint timestamp --tsa https://tsa.example.com/tsr   # the latest checkpoint, stamped
kanhe checkpoint timestamps --tsa-root tsa-root.pem            # what is kept, and whom you trust
kanhe serve --log-key log.key --tsa https://tsa.example.com/tsr   # stamps by itself, every hour

# A verifier that trusts the authority's root: when the record existed by, from outside the ledger.
kanhe verify evidence.cbor --ledger-id <ledger-id> --tsa-root tsa-root.pem --min-timestamps 1
```

Tokens are kept beside the checkpoints, never in the log, and replicas, clusters, and backups keep
them too. An export carries, as anchors, the earliest stamped checkpoint covering the record and
the latest, each with a consistency proof to the bundle's own checkpoint. A verifier that trusts the
authority reports the time by which each event existed, and refuses evidence whose ledger dates such
an event more than a minute after the authority saw it; one that does not counts the tokens and
relies on nothing. A token got another way (from a court's or a notary's service) is kept with
`checkpoint add-timestamp`: `checkpoint show --json` gives the digest to send (`timestamp_imprint`).
The browser verifier takes the authority's root certificate as it takes witness keys.

## Evidence for decades

A bundle is credible as long as its signatures are. Ed25519, ESP256, SM2, and the keys of most
time-stamp authorities will fall to a large enough quantum computer (NIST deprecates them after
2030), and then anyone could sign anything under them. What survives is a tree that something
still unbroken attested before then, since the tree binds every entry, signatures included;
and a ledger whose genesis named post-quantum keys. Kanhe keeps evidence credible both ways:

- **Post-quantum keys.** `ledger long-term` moves a ledger's root key and log key to ML-DSA in
  one step: the log key's rotation, then the root key's, each signed by the root key in effect,
  then a checkpoint with the new log key. With guardians, each rotation goes for their approval
  (`--for-approval`), and the command goes on where it stopped when run again. A ledger meant to
  last is best created with ML-DSA keys (`init` with `key generate --alg ml-dsa-65` keys): a
  classical genesis stays forgeable whatever it rotates to later.
- **Post-quantum attestations.** A witness's key may be ML-DSA, and every cosignature is
  dated with the witness's time. A checkpoint meant to be relied on for long should carry one
  post-quantum and one classical cosignature, so that neither a quantum computer nor a flaw in
  ML-DSA alone undoes it.
- **Renewals.** Whoever holds a bundle can add a newer attestation of the same ledger's tree:
  a later checkpoint, proven to extend the bundle's, with the key rotations in between and the
  cosignatures and time-stamp tokens kept beside it. It holds nothing private and changes
  nothing the bundle shows; it adds integrity and time. The ledger's server answers it with no
  token (`GET /v1/renewal?from=N`).

Every verification report states the bundle's long-term status: the latest post-quantum
attestation that covers it, or none, with the advice to renew before 2030. `kanhe status` says
the same of a ledger: whether its keys are post-quantum, when a witness last cosigned with an
ML-DSA key, and which time-stamp authority's certificate expires soon, with what to do.
The web console asks at its first run whether its records must verify for decades (yes, the
default, makes its ledger's root and log keys ML-DSA-65 from the genesis), prepares a ledger
begun with classical keys from Settings, as `ledger long-term` does, and renews proof files
someone brings back ([apps/console](apps/console/README.md)).

**Post-quantum readiness.** In `kanhe status --json`, `long_term` distinguishes the current
root and log keys, the genesis and every rotation. The adjacent `readiness` block counts
active people's, agent and device signing keys and presence credentials by algorithm family.
It identifies the public keys used for new vault files, console keys and console backups.
The same check is available in Settings and through the read-only MCP ledger status tool.
It never unlocks a key. A remote mirror leaves the server's storage unchecked. TLS connections
and previous backups are outside this check. Delivery and relay messages and executor secrets
still use X25519. Use `kanhe verify` with the witnesses you trust to establish coverage of an
individual proof file. The storage format has interoperability tests and still needs an
independent security review.

```sh
# A ledger begun with classical keys has exported evidence.cbor; its status advises.
kanhe status                        # long term: root key Ed25519 (classical), ...

# Once: both keys to ML-DSA-65, and a checkpoint with the new log key.
kanhe key generate --alg ml-dsa-65 --out root-pq.key
kanhe key generate --alg ml-dsa-65 --out log-pq.key
kanhe ledger long-term --as root.key --log-key log.key \
    --new-root-key root-pq.key --new-log-key log-pq.key --dry-run     # the plan
kanhe ledger long-term --as root.key --log-key log.key \
    --new-root-key root-pq.key --new-log-key log-pq.key
kanhe serve --log-key log.key --log-key log-pq.key                    # a server holds both

# A witness whose key is ML-DSA cosigns the new checkpoint, dated (beside a classical one).
kanhe checkpoint cosign-request --witness pq-witness.pub --out request.cbor
kanhe witness cosign request.cbor --dir witness --key pq-witness.key --out cosignature.cbor
kanhe checkpoint add-cosignature cosignature.cbor --witness pq-witness.pub

# Anyone holding the old bundle renews it: from the ledger's server, or from the ledger's
# directory (--ledger). The renewed bundle is verified before it is written.
kanhe evidence renew evidence.cbor --server https://ledger.example.com --out evidence-2026.cbor

# Verify: long_term names what keeps it credible.
kanhe verify evidence-2026.cbor --ledger-id <ledger-id> --witness pq-witness.pub --json
#   "long_term": {"post_quantum": true,
#                 "checkpoint": {"tree_size": 17, "timestamp": "...", "renewal": 1},
#                 "attested_by": [{"kind": "witness", "algorithm": "ml-dsa-65", ...}], ...}
```

Renew evidence meant to last before 2030, and again as attestations improve. A verifier can
also check a bundle as it would after a break, distrusting an algorithm from a date
(`verify --distrust`): a signature by it then counts only where a dated attestation from before
that date covers it.

### Archives

A certificate is printed once and read for decades, longer than its issuer may run a server.
Another server, a trust node typically, can archive the issuer's ledger and answer for it once
the issuer's own server is gone. The issuer gives it a token that reaches only what a replica
copies and the list of its published records (`token create NAME --scope archive`); the archive
(`archive add LEDGER_ID --source URL --token-file FILE`) keeps a verified replica (commitments
and public metadata, never sealed data) and the newest verified evidence of each published
record, fetched again when the record changes and dropped when the issuer takes it down.
`kanhe serve` then answers, with no token, `/a/LEDGER_ID/c/TOKEN` (the kept evidence, with a
renewal from the archive's copy appended) and `/a/LEDGER_ID/v1/checkpoint`, `/v1/consistency`,
and `/v1/renewal`, so that `evidence renew --server https://HOST/a/LEDGER_ID` works as with the
issuer's server; it syncs each archived ledger every hour. An archive holds no key of the
issuer's: it cannot make or change evidence, only keep what the issuer served, as of its last
sync.

Once a ledger's newest attestation is older than a year (`archive config --attest-interval`),
the archive re-attests its latest checkpoint: each public witness it is configured with that has
not cosigned it yet cosigns it, dated, and each time-stamp authority stamps it afresh, kept
beside the checkpoint so that renewals carry them (`archive attest` does it now). A witness the
issuer itself uses is never moved to a later checkpoint, so the issuer's own requests go on.
Choose a witness whose key is ML-DSA; `kanhe status` warns when every witness configured is
classical. The issuer lists the archives that keep it (`trust archive add
https://HOST/a/LEDGER_ID`, at most four); `kanhe qr` and `record publish` then name them as
fallbacks of each published record's address (`&a=`), and so do the console's certificate
links, where Settings lists, adds, and removes them. The browser verifier tries the fallbacks in
order only when the issuer's address cannot be fetched, and checks what an archive answers
exactly as it would the issuer's evidence. Links printed before an archive was listed do not
name it.

```sh
# The issuer: a token for the archive.
kanhe token create trust-node --scope archive --out archive.token
# The trust node: what re-attests, then the issuer archived and served.
kanhe archive config --witness https://witness.example.org --tsa https://tsa.example.org/tsa
kanhe archive add <ledger-id> --source https://ledger.example.com --token-file archive.token
kanhe serve --log-key log.key
# The issuer lists the archive; its links name it.
kanhe trust archive add https://trust.example.org/a/<ledger-id>
kanhe trust archive check
```

## Browser verifier

Anyone can check evidence without installing anything. `kanhe-verify.html` is one self-contained
page: the same verification code as `kanhe verify` and `contract verify`, compiled to
WebAssembly together with OpenSSL and the contract interpreter. It takes a record's evidence bundle
or a contract instance's evidence, which it checks by running the contract again on every call. It
runs entirely in the browser and uploads nothing. It works offline, even opened from disk, and it
can be hosted on any static web server. The page checks one signature after another; the CLI checks
a bundle's signatures on every core first, then runs the same verification, which takes each
outcome only for the very same key, message, and signature bytes. Long-running processes (the
server, executors, the MCP server) also remember the signatures they have verified, so a ledger's
genesis, checkpoints, and receipts are verified once, not for every bundle that carries them.

```sh
tools/wasm/build.sh            # needs Emscripten; writes build/wasm/kanhe-verify.html
```

Publish a record's evidence bundle, then print a QR code on the document, or beside the photo:

```sh
kanhe qr <record-id> --bundle-url https://example.com/evidence/photo-1016.cbor \
    --verifier-url https://example.com/verify.html --out photo-1016-qr.svg
```

Scanning the code opens the verifier with the ledger id, the record id, and the bundle's location.
The page refuses evidence about another record or from another ledger, and shows who did what,
person or AI agent, under whose authority. Opened from a link, it shows the outcome first
(verified, revoked, replaced by a newer version, or not verified), then who issued the record and
when and the fields disclosed, with the technical details folded below. It speaks English,
Traditional Chinese, and Simplified Chinese: the browser's language, or the link's `&lang=en`,
`zh-Hant`, or `zh-Hans` (a contract's report lines are in English still).

A bundle saved to a file stays as it was. To have the code show the record as it is when scanned,
revoked or replaced since included, publish the record at a private address its server answers
for anyone, with only the fields on the paper disclosed:

```sh
kanhe record publish <record-id> --disclose name,degree --url https://ledger.example.com
# published 3f2a9c01 at https://ledger.example.com/c/4kq0... (name, degree)
kanhe qr <record-id> --bundle-url https://ledger.example.com/c/4kq0... \
    --verifier-url https://example.com/verify.html --out diploma-qr.svg
kanhe record unpublish 4kq0...    # takes the address down; the record stays
```

For certificates in bulk, issued from a table and printed with their QR codes, see
`kanhe-console certificate` in [the console's README](apps/console/README.md).

## Claims

A claim confirms a condition on a record's fields without disclosing them: "the monthly salary
is above HKD 30,000.00", not the salary; "born before 2008-11-10", not the birth date. The issuer
checks the condition against the record's private data and registers a `kanhe.claim/1`
record that names the record, the condition, and the answer. Its evidence shows the condition
in words and whether the record was revoked or replaced since, and nothing of its fields.

```sh
kanhe claim issue <payslip-id> --as hr.key --if 'monthly_salary > HKD 30000.00' \
    --subject "Chan Tai Man" --until 2026-12-31
# issued claim 7c41...: holds: monthly_salary is above HKD 30,000.00
kanhe record publish <claim-id> --url https://ledger.example.com   # a QR code's address
```

Conditions compare numbers, money (`HKD 30000.00`), dates, and text with `>`, `>=`, `<`, `<=`,
`=`, `!=`, `between`, `in`, and `exists`; several `--if` must all hold. A condition that does not
hold gets no claim unless `--allow-no`, so that asking reveals nothing more than silence.

## Range proofs

A claim answers one question the issuer was asked. A **provable value** lets whoever holds
it answer such questions without the issuer: the issuer marks a field's value provable when
it issues the record, and hands the value's **opening** to the person it belongs to in a
range openings file. With the record's evidence, they then prove that the value is at least,
at most, or between bounds of their choosing, "born on or before 2008-11-21", "a monthly salary
of at least HKD 30,000.00", and the verifier learns the statement and nothing else of the
value. The proofs are zero-knowledge proofs (Longfellow ZK: hash-based, with no trusted
setup), checked offline like the rest of the evidence
([spec section 11.3](spec/README.md#113-range-proofs-v022)).

```sh
# The issuer marks values provable (number, number:SCALE, money:CCY:SCALE, or date), and
# hands their openings to the person they belong to, privately:
kanhe record issue --as hr.key --type example.org.staff/1 --field born=2001-04-02 \
    --field monthly_salary="HKD 32,000.50" --provable born:date --provable monthly_salary:money:HKD:2
kanhe record openings export <record-id> --out chan.kanheopenings
kanhe record openings show chan.kanheopenings          # its record and names; --values shows more
# The holder proves a statement in the record's evidence, bound to the relying party's
# challenge if it gave one; the proof replaces any earlier one of that value:
kanhe evidence prove staff.cbor --field born --at-most 2008-11-21 \
    --openings chan.kanheopenings --context 5f1e0c9a --out for-the-shop.cbor
# proved: born is at most 2008-11-21 (context 5f1e0c9a)
kanhe verify for-the-shop.cbor --ledger-id <ledger-id> --range-context 5f1e0c9a
kanhe evidence proof list for-the-shop.cbor            # the proofs, in words
kanhe evidence proof remove for-the-shop.cbor born --in-place
```

The issuer proves from its own vault in the same way, with `--ledger` instead of `--openings`;
in the web console, a kind marks a number or a date provable, and a document's page proves a
range or saves its openings file for the holder.
Each opening is checked against the commitment in the record's registration before proving, a
value outside the bounds makes no proof, and the new bundle is verified before it is written.
That a commitment is the field's value is the issuer's word, as a claim's answer is, and the
report says so.

## Where a record came from

A record can name the records it was made from, its **sources**, on its own ledger or on
another organization's, and the **script** that made it: one version of a program, approved
in person by a person of the organization, by its files' hashes. A risk score names the loan
book and the land title it was computed from and the model that computed it; its evidence
shows each, says where each source stood when the score was made and now, and warns if one
was revoked or replaced since. The score itself stays as it is: whoever relies on it decides.

```sh
# Approved once, in person (a passkey, or a hardware key with its PIN):
kanhe script approve risk-model 3.2 model/ run.py --deterministic --runtime "python 3.12" \
    --as officer.key --presence-key "pkcs11:token=UKey;object=officer?module-path=/path/to/vendor.so"
kanhe script check <script-id> ./deployed      # the files on disk, against the approval
# Each record names its script and sources; another ledger's source comes with its evidence:
kanhe record issue --as engine.key --type example.org.risk-score/1 --field score=710 \
    --script <script-id> --source <loan-book-id> --source <registry-ledger-id>:<title-id> \
    --source-proof title.cbor
# Anyone, with the sources' own evidence in a folder, follows the chain level by level:
kanhe verify score.cbor --follow sources/
#   Script       risk-model 3.2 (2 files, deterministic, python 3.12), approved in person by ...
#   Source       example.org.land-title/1 (id 9c1e...) on Land Registry's ledger: live when ...
```

A script is withdrawn with `script revoke`: records can no longer name it, and the evidence of
those that did says so. A source on another ledger is shown by its proof (`record source prove`
keeps a newer one), or as not provided.

A script stated `--deterministic` can be run again. An auditor given the record's evidence with
the fields to check disclosed, each source's evidence with the fields the script reads, and the
script's files runs it and compares what it prints with what the record holds, each value
proven against the record's commitment:

```sh
kanhe record recompute score.cbor --script-dir ./model --run "python3 run.py" \
    --source book.cbor --source title.cbor --ledger-id <bank-ledger-id>
#   Files        2 in ./model, each as approved
#     band: cannot be checked (not disclosed)
#     score: match
#   Recomputed: every field compared matches (1 of 1 disclosed).
```

It verifies each bundle, checks every file against the approval, and runs `--run` in that
directory without a shell (split into words, nothing expanded), with a minimal environment and a
time limit; the script gets the sources' disclosed fields as one line of JSON on its stdin and
prints the fields it makes as a JSON object. Exit status 0 when every field compared matches, 3
when one differs. A script that is withdrawn, or not stated deterministic, is not recomputed.

## Trust nodes

A ledger's id says which ledger issued a record, not who runs it: the organization name in its
genesis is its own word. A trust node is any ledger that checks who runs other ledgers and says
so in a `kanhe.membership/1` record: "ledger 1a2b... is Kowloon Example School, company
12345678, Hong Kong, checked". The member fetches its proof and its evidence carries it from then
on. A verifier believes the trust nodes it chose, named by its own list and never by the
evidence, and sees whether the membership was active when the record was issued:

```sh
# The trust node:
kanhe trust member add <school-ledger-id> --name "Kowloon Example School" --verified \
    --registration 12345678 --jurisdiction HK --as checker.key
kanhe serve --log-key log.key ...          # serves the proof at /m/<school-ledger-id>
# The school, once:
kanhe trust node add hktrust --ledger-id <trust-node-ledger-id> --url https://trust.example.org
kanhe trust node fetch                      # again from time to time
# Anyone:
kanhe verify diploma.cbor --trust-node "<trust-node-ledger-id>=HK Trust"
#   Member       per HK Trust (trust node 3f9a...), which you trust
#                Kowloon Example School: an organization, checked by the trust node, ...
```

A membership is suspended, resumed, ended, or revoked by the trust node (`trust member
suspend|resume|end|revoke`). A proof shows the membership as of its checkpoint; fetch a fresh one
from `/m/<ledger-id>` to check more recent standing. The local
`--require-membership` option requires a verified membership from a trusted
node with active standing at registration and a proof whose checkpoint reaches
at least that time. An older proof may describe an earlier active membership
without satisfying this requirement.

## An independent verifier

[`verifiers/python`](verifiers/python/README.md) verifies evidence again, in Python: a record's,
and an instance's contract evidence, running every call's contract again. It was written from the
specification and the test vectors alone, without reading the C++ code. Every test run hands both
verifiers the same evidence: valid, damaged, and forged at the specification's edges. They must
agree.

```sh
PYTHONPATH=verifiers/python python3 -m kanhe_verify evidence.cbor --ledger-id <ledger-id>
PYTHONPATH=verifiers/python python3 -m kanhe_verify contract deal.cbor --ledger-id <home-id>
```

## Running a ledger as a service

**Node and trust** shows availability, role, current and validated heights,
snapshot replay progress, the checkpoint and recovery coverage. In client mode,
`kanhe status --json` separates local mirror checks from `server_report`.
Use `kanhe audit` to check local history. The
[operating procedure](examples/trust-workflow/README.md#3-check-the-node)
covers interrupted replay, a sealed backup check and an isolated restore.

`kanhe serve` exposes a ledger over HTTP (API v1, described by `kanhe serve --help`). Signed
statements are the authorization: the server only checks API tokens, which gate access because
statements reveal metadata. The server holds the ledger's lock only while it writes (groups
back to back keep it until the writer runs out of work), so every other command keeps working on
the same ledger.

The server is built for many clients at once. Connections are spread over a pool of I/O threads
(`--threads`, one per core by default), and reads run on all of them in parallel. Writes queue for a
single writer, which commits everything that queued during the previous sync as one group: one
lock, one sync, and signatures checked and contract calls run on every core (a call's run counts
only if its input is still the same when the call's turn comes). The next group is validated while
one syncs, and readers wait only while a statement is applied, never for a group's contract runs or
its sync. Readers only ever see durable entries, and nothing is answered before it is durable.
`kanhe-bench http` measures it.

```sh
kanhe token create app --scope submit,read --out app.token   # shown once; only its hash is kept
kanhe token create replica --scope read --out replica.token
kanhe serve --listen 0.0.0.0:8080 --log-key log.key --tls-cert cert.pem --tls-key key.pem

# Elsewhere: a replica copies the ledger and re-validates every entry and checkpoint it copies.
KANHE_TOKEN=$(cat replica.token) kanhe replica init --from https://ledger.example.com \
    --ledger-id LEDGER_ID --ledger ./replica
kanhe replica sync --ledger ./replica --follow
kanhe serve --ledger ./replica --listen 0.0.0.0:8080       # read-only, for verifiers and reports

# Backups: one file, re-validated on restore. Sign them with the log key: a restore takes what no
# checkpoint covers (the newest entries, tokens, the vault) only from a signed backup.
kanhe backup create --ledger ./replica --out ledger.khb --log-key log.key
kanhe backup verify ledger.khb
kanhe backup restore ledger.khb --ledger ./restored
```

**Snapshots.** Opening a ledger replays and re-validates its whole log, which takes minutes for
millions of entries. After a checkpoint, once the log has grown 100,000 entries since the last
(`serve --snapshot-interval`), the ledger writes a snapshot of its state beside the log, and later
opens start from the newest one that checks against the log (its leaves, roots, and state
commitment), replaying only what follows. The integrity check is not dropped, only moved: a server
opened from a snapshot replays the whole log on a thread of its own and stops serving if the state
differs, and `kanhe audit` does the same. A snapshot never leaves its machine; replicas,
restores, and cluster members validate every entry they take, and make their own (`ledger snapshot
create|show|remove`).

A replica copies only what the log key signed: each checkpoint is checked first, and the entries
it covers must lead to its root before any is taken, so a replica trails its primary by the
checkpoint interval. It stops (exit 3) at the first entry that does not validate, and refuses
histories that were rolled back, so a compromised primary cannot rewrite a replica's copy. If the primary is lost,
stop it for good and run `kanhe replica promote`; witnesses would detect two primaries signing.
Operations: `GET /healthz`, Prometheus metrics at `GET /metrics`, an access log in JSON lines on
stderr, automatic checkpoints (`--checkpoint-interval`), and graceful shutdown on SIGTERM. The
`Dockerfile` builds a small image that runs as a non-root user with the ledger in `/data`.

**Operating a server.** The optional [monitoring guide](deploy/monitoring/README.md)
connects local checks to Prometheus and a provisioned Grafana dashboard. Ledger read
tokens stay on their nodes. The [Ansible guide](deploy/ansible/README.md) covers a
first Debian installation and a rolling upgrade with signed backup checks. Both
work independently of the desktop and the browser verifier.

**A web console.** `kanhe-console run` serves the ledger with a web console beside its API,
for one person on their computer or a company on its server: setting a ledger up, signing people
in with passkeys, documents and their proof, rules written and deployed, things under them,
parties, machines and AI agents, and backups, each statement approved with a passkey. It is an
application on the chain, in [`apps/console/`](apps/console/README.md).

**A search index.** `kanhe-index serve` serves a ledger read-only, beside its primary or on a
replica, with searches and reports over its records and things (`GET /v1/records`,
`/v1/instances`, `/v1/reports/...`), from an index it keeps beside the ledger; `kanhe-index
search` and `report` read the same index on the command line. It is an application too, in
[`apps/index/`](apps/index/README.md).

## Working through a server

Most commands also run against a server instead of a ledger directory: pass `--server URL` (or set
`$KANHE_SERVER`) with an API token (`--token-file`, or `$KANHE_TOKEN`). The client keeps a
mirror of the ledger in its cache and brings it up to date first, re-validating every entry and
checkpoint, so everything it shows was verified on this machine; a server that rolls back or forks
what the client saw before is refused. Statements are signed here and sent to the server, so keys
never leave the client. A record's private data is sealed here to the server's vault key and sent
with the record.

```sh
export KANHE_SERVER=https://ledger.example.com KANHE_TOKEN=$(cat app.token)
kanhe status --ledger-id LEDGER_ID        # the first use pins the ledger the URL serves
kanhe record issue --as alice.key --type example.org.photo/1 --field taken=2026-10-16
kanhe checkpoint create                    # the server signs (admin token); the client checks
kanhe export RECORD --disclose taken --vault-key vault.key --out evidence.cbor
```

The ledger id must be given on first use of an `http://` URL. Commands that administer the server's
own files and keys or its peers and trust nodes (`init`, `serve`, `token`, `replica`, `backup`,
`vault`, `peer`, `access`, `relay`, `archive`, `cluster init` and `join`, `contract send` and
`fetch`, `keeper due`, `record source`, `trust node` and `archive`) run where the ledger is.

## Clusters and failover

Three (or five) nodes can keep one ledger with Raft. The leader takes the writes; each group of
statements is acknowledged only once a majority holds it durably, and every member applies it to
its own ledger, so their files are identical. If the leader fails, the others elect a new one within
seconds, and no acknowledged write is lost. Followers serve reads and send writers to the leader.

```sh
# The founder, from a fully checkpointed ledger:
kanhe cluster init --ledger ./node1 --id 1 --raft node1:7001 --api https://node1:8443
kanhe serve --cluster --ledger ./node1 --log-key log.key --listen 0.0.0.0:8443 ...
# Each other member copies the ledger, runs, and is added by the leader:
kanhe cluster join --ledger ./node2 --from https://node1:8443 --id 2 --raft node2:7001 \
    --api https://node2:8443 --secret-file secret
kanhe serve --cluster --ledger ./node2 --log-key log.key --listen 0.0.0.0:8443 ...
kanhe cluster add --server https://node1:8443 --id 2 --raft node2:7001 --api https://node2:8443
kanhe cluster status --server https://node2:8443
```

Members authenticate every Raft message with the cluster's shared secret. Each member holds the log
key (in its own HSM, or a key file) to sign checkpoints while it leads. A member's files belong to
it while it runs: use the command line with `--server`. `deploy/cluster/compose.yaml` runs a
three-member cluster on one Docker host, with an executor service beside it.


## Working with other parties

Two parties, each with its own ledger, can share records without a platform between them. Say a
reviewer asks another organization for one of its records:

```sh
# Each side pins the other's ledger by its id. An invitation code carries it, with the
# inviter's name, the URL of its API, and a token issued for the invited party: one code each
# way, sent to that party only, and the fingerprint (the id's first 20 hex digits) compared by
# voice. Accepting adds the peer, its token kept owner-only.
kanhe peer invite reviewer --url https://ledger.holder.example      # on the holder: a khp_ code
kanhe peer accept khp_... --name holder                              # on the reviewer
kanhe peer invite holder --url https://ledger.reviewer.example      # and back
kanhe peer accept khp_... --name reviewer                            # on the holder
# Or by hand: kanhe peer add holder --ledger-id <id> --url <url> --token-file holder.token

# The reviewer asks (a request record on its own ledger, with a key made for this request).
kanhe access request --peer holder --record <id> --purpose "annual review" \
    --fields result --attachments report.pdf --as reviewer.key --log-key log.key --send

# The holder sees who asked and under whose authority, and grants (a grant record on its ledger);
# a file kept with the record serves without --attach. Or dismisses it: nothing is recorded.
kanhe access inbox
kanhe access grant <request> --as approver.key --log-key log.key --attach report.pdf=report.pdf
kanhe access dismiss <request>

# The reviewer fetches and checks everything against the holder's ledger, then acknowledges
# (a receipt record on its ledger, sent back).
kanhe access fetch --peer holder --request <request> --out delivery.cbor
kanhe access accept delivery.cbor --as reviewer.key --log-key log.key --save-dir received --send
```

Each step is a record on the acting party's own ledger, so delegations decide who may request,
grant, or acknowledge, and proof of presence shows when a person approved. Each side checks the
other's step with the offline evidence verifier, pinned to the peer's ledger id. The delivery
holds the grant's evidence and the record's, with only the granted fields and attachments, sealed
with HPKE to the request's key. The recipient checks every field and file against the record's
commitments. Revoking a grant (`record revoke`) stops future deliveries, and receipts make access
accountable. The same exchange works with files instead of the API (`--out`, then
`access grant FILE`, `access accept FILE`, `access receipt FILE`).

A party may ask instead only whether a condition holds in the record: a bank asks an employer
whether a salary is above an amount, and never sees the salary. The holder's answer is a claim
(above) that names the request; the reviewer checks that it answers that request, about that
record, with that condition, and acknowledges it as it acknowledges a delivery.

```sh
kanhe access request --peer holder --record <id> --purpose "eligibility check" \
    --if 'monthly_salary > HKD 30000' --as reviewer.key --log-key log.key --send
kanhe access answer <request> --as approver.key --log-key log.key   # on the holder
kanhe access fetch --peer holder --request <request> --out answer.cbor
kanhe access accept answer.cbor --as reviewer.key --log-key log.key --send
```

If the condition does not hold, nothing is answered unless the holder chooses to say so
(`--allow-no`), so a refusal looks like silence.

Two parties can also witness each other's ledgers. `kanhe serve --witness-dir DIR
--witness-key KEY` cosigns a peer's checkpoints online, and the peer runs
`kanhe checkpoint cosign-request --peer NAME --send`. `peer invite --witness-key PUB` puts the
witness's key in the code, and the witness follows the peer's ledger from its genesis entry
(`witness add-log --genesis FILE`; a peer reads it at `GET /v1/genesis`), so it follows the peer's
key rotations too. No third party is needed for neither side to be able to rewrite its history
unseen. The web console does all of this by itself for its parties.

## Contracts

A contract is a WebAssembly module deployed on a ledger, its *home*, that governs *instances*:
the things its rules are about, whatever they are. The home records a call on an instance only
if the contract, run on the call, accepts it. Parties on other ledgers consent on their own
ledgers, and anyone holding an instance's evidence runs the contract again on every call.
Contracts run in a deterministic, integer-only profile with metered fuel, so every verifier, the
browser included, reaches the same result. A home and parties on other ledgers:

```sh
# The home deploys a contract written in Bo and creates an instance, naming the parties.
bo build rules.bo --out rules.boc
kanhe contract deploy rules.boc --as root.key
kanhe contract create <contract> create --args '{"fields": {...}, "parties": {...}}' --as clerk.key

# Its registrar records calls that need other parties' consents: a device with a delegation
# for calls on this contract only.
kanhe delegation grant --as root.key --to <registrar> --allow contract-call --contracts <contract>
kanhe serve --log-key log.key --registrar-key registrar.key ...

# Another party proposes a call; the contract names whose consents it needs. Each party sees
# the call's terms and consents on its own ledger; the last consent gets the call recorded.
kanhe contract propose <instance> sign --peer home
kanhe contract pending --peer home
kanhe contract consent --peer home --call <call> --as approver.key --log-key log.key --send

# Anyone: verify the instance offline, every call run again and every consent checked; and
# rebuild the contract's code from the Bo source its deploy carries.
kanhe contract fetch --peer home --instance <instance> --out instance.cbor
kanhe contract verify instance.cbor --ledger-id <home-ledger-id> --deploy-out rules.boc
bo rebuild rules.boc
```

Arguments are written in CBOR diagnostic notation: JSON without floating point, plus byte strings
(`h'00ff'`), keys of any type, and tags (`--args-cbor FILE` takes them encoded). `contract call
--dry-run` shows what the contract would do. A consent names exact terms, among them the instance's
*head* and a digest of the arguments, so it applies to one call, once. Without a registrar, or
between ledgers that do not reach each other's APIs, consents travel as files (`.kanhe`, by any
channel): the home writes a *proposal* with the call's terms and the instance's evidence
(`contract proposal <instance> sign --args ... --out sign.kanhe`); each party checks it offline
(`contract file show sign.kanhe`) and consents on its own ledger, which writes the *consent*
file to send back (`contract consent --proposal sign.kanhe --out ok.kanhe`); and the home
records the call with the consent files, its arguments taken from them (`contract call
<instance> sign --consent ok.kanhe`). `contract verify` shows each call, its outcome, and who consented: a
person who proved presence, a key alone, or an AI agent and its model. The browser verifier shows
the same report. Delegations can be limited to contracts (`delegation grant --contracts`), and
`contract retire` stops new instances while existing ones carry on. `contract deploy WASM
--function NAME=KIND --compiler TEXT` deploys a module built some other way. The
[examples](#examples) walk through contracts end to end, narrated, from two people lending a
camera to organizations whose AI agents consent through MCP.

A call may also create instances of its contract, its *parts* (spec v0.7), such as one thing
divided among several holders: up to 16 per call, at most 8 generations deep. A part is an
instance like any other, held by its own parties: they propose calls on it, consent to them, and
fetch its evidence, which carries its ancestors' calls up to each division, consents and all. So
whoever takes a part three generations down verifies its whole chain offline:

```sh
kanhe contract propose <instance> split --peer home \
    --args "{\"parts\": [600, 400], \"recipients\": [h'<ledger A>', h'<ledger B>']}"
kanhe contract instances --parent <instance>      # the parts its calls created
kanhe contract instance <part>                    # its parent, depth, position, and ancestors
kanhe contract fetch --peer home --instance <part> --out part.cbor
kanhe contract verify part.cbor --ledger-id <home-ledger-id>   # its ancestors first, then its own calls
```

The ledger refuses a call that creates parts on a retired contract or at depth 8; `--dry-run` and
the registrar give the ledger's reason before anything is signed.

A call may also make *requests* (spec v0.8): work for an executor outside the ledger, each with a
kind (such as `notify`), params, a deadline, and the function an answer calls. A request stays
open until one answer closes it: done, failed, or expired (once its deadline has come); a late
answer is recorded as late, and the contract reacts to each answer, perhaps asking again. An
executor is a device or an AI agent whose delegation covers calls on some contracts, of their
reply functions, answering requests of some kinds only (scope keys 7 to 9), so its key can do
nothing else:

```sh
kanhe executor add Notifier --contract <contract> --kinds notify --key-out notifier.key --as root.key
kanhe request list --open                      # what contracts asked for, and what is overdue
kanhe request answer <request> --done --args '{"ref": "N-1"}' --as notifier.key
kanhe request answer <request> --failed --reason unavailable --as clerk.key   # by hand
kanhe request cancel <request> --as clerk.key  # answered failed, reason cancelled
kanhe contract verify instance.cbor --ledger-id <home-ledger-id> --require-answered
```

`contract verify` shows each call's requests and the answer it gives (who gave it, under which
delegation, how late), and the open requests, overdue once the checkpoint's time has passed their
deadline; `--require-answered` fails evidence with overdue requests. A server lists requests for
executors at `GET /v1/requests`, as a long poll (`request wait` asks it), under an `executor`
token that submits answers and nothing else; what it lists is a hint, and an executor checks a
request in the instance's verified evidence before acting on it.

**Executors at work.** `executor run` is that loop: it polls the server for the kinds its
connectors serve, verifies each request open in the instance's evidence, journals it (synced
before every outside action), hands it to the connector its config routes the contract and kind
to, and signs and sends the answer. A connector is a child process that speaks JSON lines over
stdin and stdout, in any language, and never sees the signing key
([`spec/connectors.md`](spec/connectors.md)); two ship with Kanhe. `webhook` POSTs each request
to a URL, signed with HMAC-SHA-256, and `command` runs a program per request, without a shell,
with the request on its stdin:

```sh
kanhe executor add Notifier --contract <contract> --kinds notify,http.post \
    --key-out notifier.key --config-out notifier.json --as root.key
printf '%s' "$HOOK_KEY" | kanhe executor secret set hook-key --state notifier-state
kanhe executor connector add notices --config notifier.json --type webhook --kinds notify \
    --url https://hooks.example.com/ledger --secret hook-key
kanhe executor connector add poster --config notifier.json --type command --kinds http.post \
    --program /usr/local/bin/post-request --timeout 60
kanhe executor check --config notifier.json --state notifier-state
kanhe executor run --config notifier.json --state notifier-state \
    --server https://ledger.example.com --token-file executor.token --as notifier.key
kanhe executor journal list --state notifier-state   # what it did, and why
```

A `command` or `program` connector may name the approved script it runs
(`executor connector add ... --script <script-id>`, checked on the executor's ledger): the
answers made from its outcomes then name that script in their provenance, as records do, and
the ledger refuses them once the script is withdrawn.

It works several requests at once (`--concurrency`, by default one per core), one at a time
per instance. Before acting it verifies the instance's signed history for the configured
ledger. A checkpoint behind the listed call or instance head prompts another read with
backoff. An answer carries the result (external ids, statuses and codes only), a failure's
reason and the salted digest of the response. The response stays in the journal for later
disclosure. Secrets are sealed with HPKE and reach a connector only over its pipe.

**The receiver must deduplicate by request id.** The ledger accepts at most one answer.
A server lease coordinates copies of one executor, but an action can outlive a lease or
its reply can be lost. Save the id and result with the external effect and return that result
on a retry. A cluster's leader serves executor evidence and lease polls. When leadership
changes, pending lease polls must retry and the new leader grants fresh leases. Retries
back off to 30 seconds for the ledger and 5 minutes for the outside system.

**Upgrading an executor.** Keep its state directory. On startup it looks for previously
unverified requests still open, even behind its saved cursor. It verifies them again before
starting any work and sends saved outcomes without repeating the operation. Check
`kanhe executor journal list --state notifier-state --open --json` for
`reconciliation_required`. For each such entry an earlier attempt has an unknown outcome.
Check the receiver's records by request id before considering a replay. See
[the recovery rules](spec/connectors.md#4-what-the-runtime-does-with-an-outcome).
`deploy/cluster/compose.yaml` runs one beside the three-member cluster, with a sample contract,
a `command` connector, and its secret from a Docker secret, never in the image.

**Relying on an instance's state.** When a party acts on an instance's state, say that a thing is
not already promised to someone else, it waits until the call that put it there is in a
checkpoint cosigned by witnesses it trusts, and parties that rely on one instance share a witness:
a home can then show neither of them a different history (spec section 13). The protocol does not
know what a state means; read the contract, or its contract text, and rebuild its code from the
source.

## The Bo language

Contracts are written in Bo, whose keywords read as English, Traditional Chinese, or Simplified
Chinese, freely mixed, with a built-in vocabulary of words with fixed meanings; `bo` builds a
contract to code, writes the contract text the parties read, runs its tests, and rebuilds a
deployed contract from the source its deploy carries. The chain knows no contract language: it
runs the code and keeps the source. The language and its compiler are in
[`bo/`](bo/README.md); its reference is [`spec/bo.md`](spec/bo.md).

## AI agents (MCP)

`kanhe mcp --ledger DIR --as AGENT_KEY` runs a Model Context Protocol server over stdio
(revision 2026-07-28, with fallback to earlier revisions). The agent can look up its identity and
delegations, query and issue records, endorse, move records through their lifecycle, read
contract instances, and verify evidence from others. Every action is signed with the agent's own key, refused by the ledger if
its delegation does not cover it, and recorded with provenance: its model, a hash of the inputs it
acted on, and the digest of the tool it used. Verification reports show all of this. MCP clients
start the server without a terminal, so give it the agent key's passphrase with
`--passphrase-file` or `KANHE_PASSPHRASE`. The files the agent names (attachments, evidence to
verify, a consent to keep) are taken from one directory, `--files` (by default the one the
server starts in): a path outside it, or a link that leads out of it, is refused. An agent may
mark the values of the records it issues provable (`provable` on `kanhe_issue_record`), require
its own challenge of the range proofs in evidence it verifies (`range_context` on
`kanhe_verify_evidence`), and prove a value's bounds from a range openings file put in that
directory (`kanhe_prove_range`).

An operator can start MCP with `--policy FILE --policy-sha256 HEX`. The
verification tool checks that file on every call and refuses an override.
An agent's record can be held for human approval before registration.
Private fields stay out of the request by default. Opting in at process
startup with `--show-approval-fields` shares those values with every reader
of the pending request. See [the example and disclosure boundaries](examples/trust-workflow/README.md#2-review-a-replacement).

Agents take part in contracts too. On their own organization's ledger they create and call
instances (`kanhe_call_contract`): the contract runs first, and the result says what it decided,
whether it accepted the call, whose consents it still needs, or why it refuses. With another
organization's registrar they review the calls it holds and the instance itself
(`kanhe_list_pending_calls`, `kanhe_fetch_instance`), propose calls
(`kanhe_propose_contract_call`), and consent on their own ledger
(`kanhe_consent_contract_call`). A consent travels as evidence, so start the server with the
ledger's `--log-key` to let the agent consent. Arguments are CBOR diagnostic notation, as on the
command line. An agent can also be an executor: it lists the requests contracts made
(`kanhe_list_requests`, `kanhe_get_request`) and answers those its delegation covers
(`kanhe_answer_request`), each answer recorded with its provenance. `kanhe mcp --help`
lists every tool. `kanhe record recompute` is not among them: it runs a program the person
names.

With `--server URL` (and `--token-file`, `--ledger-id`, as for every command in client mode), the
agent works on a ledger a server or a cluster serves, through a verified local mirror: it reads,
calls, and answers there, its statements signed on its own computer. The tools that reach
other organizations need a ledger directory's peers, so they are refused in client mode.

## Examples

[`examples/`](examples/) holds complete stories built on the generic core. Each is a Bo contract
with its tests, a script that runs the story on one computer, narrated step by step, each party
with a ledger of its own, and a short README. They are examples, not features: Kanhe knows none
of these things, and every one of them can be changed or written anew.

| Example | What it shows |
|---|---|
| [day-student](examples/day-student/) | A school's offices: a student's application signed by four offices in turn while the form keeps changing, each version its own deploy so work started on an older form finishes as started; private fields, with security shown only name and class |
| [lending](examples/lending/) | Two people: a camera lent and brought back, the borrower's consent on his own ledger, private details in a record, the history verified offline. No server |
| [supply-agreement](examples/supply-agreement/) | Trade: an agreement signed once a supplier's manager and a bank's AI agent (through MCP) consent; a registrar; SM2 and SM3 |
| [receivable-financing](examples/receivable-financing/) | A receivable pledged to a bank, a second pledge on that instance refused, then released, sold and paid, with a regulator as witness |
| [procure-to-pay](examples/procure-to-pay/) | Use the console or the CLI. Match an order, two deliveries and an invoice, check a changed account and collect two approvals. Recover a lost reply, reconcile the simulated receipt and verify the evidence offline. |
| [supply-chain-privacy](examples/supply-chain-privacy/) | Supply-chain privacy: a tier-1 supplier's order to its own supplier with fields disclosed one by one so the tier-2 supplier never learns who the customer is, while the bank sees everything and lends against the pledged receivable |
| [multi-tier-split](examples/multi-tier-split/) | Supply-chain finance: a receivable split down a supply chain across six organizations, a part pledged after its chain is verified offline |
| [shipment](examples/shipment/) | A chain of custody: goods kept cold handed from a shipper to a carrier, a transit warehouse, and a consignee; a driver signs each handover in person, a data logger (a device) posts readings, a keeper marks the shipment late, a charge per day late, a QR code at delivery, a delivery notice an executor sends and answers, an insurer's claim; SM2 and SM3 |
| [events](examples/events/) | Custom vocabulary: a concert ticket in the words of the organizer's own vocabulary pack (`events.vocab`, in three languages with standard terms), deployed with the pack embedded so anyone verifies it without the file |
| [idc-hosting](examples/idc-hosting/) | Services: a server rented and billed each month, on the `services` and `commerce` packs; the provider's ledger on a three-member cluster with its keeper; an executor with two webhooks (a control panel, a billing system); a notice answered by an AI agent through MCP and a payment answered by hand; suspended when overdue, resumed when paid, terminated and its address reclaimed |

The scripts run in the test suite (`ctest -R demo_`), so they keep working.

## Known limits

What the chain does not do yet, as of this version (the Bo language's own are in
[its README](bo/README.md#known-limits)):

- **An executor's journal** closes a request that someone else answered (a person by hand, a
  keeper's expiry) only when its next retry comes up, after its backoff.
- **An executor asks one server** (`--server`): while that member is down it waits and tries
  again; it does not fail over to another member by itself. Point it at a load balancer, or
  restart it with another member's address.
- **MCP through a server** (`mcp --server`) works on the home ledger only: its tools that reach
  other organizations' ledgers need their peers, which belong to a ledger directory.
- **Connectors:** `webhook` and `command` ship with Kanhe; a connector for another system is
  a program of its own, on the same protocol ([`spec/connectors.md`](spec/connectors.md)).
- **Opening from a snapshot** still reads the log's file, decodes the state, and rebuilds the two
  Merkle trees, on every core: about eleven times faster than a full replay (3.9 s against 43 s
  for a million entries on an 8-core server), not instant. A snapshot takes about 240 bytes of
  disk an entry, twice (two files).
- **Time-stamp authorities** are trusted through their certificate chains at the token's time;
  revocation (CRL, OCSP) is not checked. Tokens signed with SM2 verify where OpenSSL verifies
  them. The web console has no screen for them yet: `kanhe-console run --tsa URL` stamps, and the
  command line lists them.
- **The independent verifier** checks the code a contract runs, not the Bo source it was built
  from (`--deploy-out` writes the deploy for `bo rebuild`); it is slow on heavy contracts.
- **Kept files** (`record issue --keep-files`, `record file add`) are kept by a single server or
  ledger directory: a cluster refuses them for now (it would not replicate them), and a backup
  of a cluster's member does not hold them.
- **Access between organizations** (requests, deliveries, receipts) works with a single server:
  a cluster refuses peers' access requests and receipts for now (it would not replicate them).
- **Credentials** are secured with JOSE; SD-JWT VC, which the EU's digital identity wallet asks
  for, is planned.
- **Long-term evidence:** renewing the hash (if SHA-256 or SM3 ever weakens;
  [spec section 11.2](spec/README.md#112-hash-renewal-informative)) is described, not built.
- **`KANHE_CLOCK_OFFSET`** is for demonstrations and tests only (`serve` refuses it without
  `--allow-clock-offset`); a ledger keeps the later times it recorded.

## Security

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, not in public
issues. What evidence proves, and what it does not, is in
[the specification's security considerations](spec/README.md#17-security-considerations).

### Known security items

Open items from the security review of this version:

- **Checkpoints hold up writes.** Making a checkpoint holds the ledger's state lock across two
  disk syncs, so writes wait while a checkpoint is made (a performance trade-off).
- **A log file shortened from outside the ledger** can crash the process that maps it (a bus
  error) instead of failing with an error. It takes write access to the ledger's files.
- **The HTTP server parses a request's headers again on each read**, so a client that sends its
  headers slowly costs more CPU than it should (the header timeout and connection limits bound
  it).
- **PINs typed at a prompt** (for keys on tokens) are not wiped from memory after use.
- **The vault key is not anchored in the log.** The key that seals records' private values is
  not recorded in the ledger's signed log: a replica takes it from its primary as served.
  Anchoring it is a protocol change.
- **A restore holds the backup's files in memory**, so restoring a large backup needs as much
  memory.
- **Delivered records are not required to be witnessed.** `access accept` checks a delivery
  against the granter's ledger, but cannot yet require witness cosignatures on the delivered
  record's evidence.

## Building

Portable code is the default for distribution. For a known deployment,
[CPU profiles and performance measurement](bench/README.md) covers AMD EPYC
7002 through 9005, Intel Xeon generations and 64-bit Arm. It also explains
CPU affinity, container quotas and the difference between `KANHE_THREADS`
and the server's `--threads`.

Requirements:

- GCC 16 (primary) or a recent Clang (tested with Clang 23)
- CMake 3.28+ and Ninja
- OpenSSL 3.5+
- Optional: the p11-kit headers, for keys on tokens (PKCS #11), and SoftHSM to test them
- Optional: Python 3, to check the Bo runtime on the reference interpreter

```sh
cmake --preset gcc-debug
cmake --build --preset gcc-debug
ctest --preset gcc-debug
```

Other presets: `gcc-release`, `gcc-asan` (the Bo compiler's tests with AddressSanitizer + UndefinedBehaviorSanitizer), `clang-debug`, `clang-asan` (AddressSanitizer + UndefinedBehaviorSanitizer), `clang-tsan` (ThreadSanitizer), and `clang-fuzz` (libFuzzer targets).

The Bo compiler (`bo/`) needs GCC 16 for C++26 static reflection and contracts. `KANHE_BO`
chooses: `AUTO` (the default) builds it when the compiler can, `ON` (the GCC presets) requires
it, `OFF` leaves it out. Clang builds everything else, the compiler's front end included, so
that libFuzzer can fuzz what reads untrusted source.

The browser verifier is tested against evidence from the native tool. A Node.js test requires its
report to match `kanhe verify --json` (and `contract verify --json`) exactly, and a Chromium
test drives the page:

```sh
tools/wasm/build.sh
(cd tests/browser && npm ci && npx playwright install chromium)
tests/browser/run.sh build/gcc-debug/bin/kanhe build/wasm
```

`tests/cli/serve.sh` runs a server, a replica, and backups end to end; `tests/node/` covers the
HTTP parser and the API over real sockets, including a primary that serves a forged history.

Fuzz targets cover every parser of untrusted input, Bo language and vocabulary packs included. `make_seeds` writes valid objects (evidence bundles, access records, signed backups, passkey registrations, requests, the official packs and the example's vocabulary pack) to start each corpus from, so mutations reach the checks behind the signatures:

```sh
cmake --preset clang-fuzz && cmake --build --preset clang-fuzz
./build/clang-fuzz/fuzz/make_seeds corpus
./build/clang-fuzz/fuzz/protocol_parse_fuzz corpus/protocol_parse_fuzz -max_total_time=300
```

The Bo compiler's lowering is GCC-only and libFuzzer is Clang-only, so its fuzzer, `bo_build_fuzz`, is a GCC program that drives itself: it generates contracts from random bytes, compiles them written in English and in mixed languages (which must give the same bytes), and runs the code on generated calls (`build/gcc-asan/tests/bo_build_fuzz -max_total_time=120`).

Test vectors in `testvectors/` come from implementations independent of Kanhe.
`tools/testvectors/generate.py` generates the protocol cases and `tools/testvectors/bo_vectors.py`
writes the Bo compiler's from a GCC build. [NIST ACVP cases](spec/README.md#18-test-vectors)
check all three ML-DSA signature sizes in both verifiers and ML-KEM-768 public key validation
in the storage backend. The tests run offline.

`tools/ci-local.sh` runs the Linux jobs of the CI workflow in CI's container image under Podman (or Docker), with logs in `build/ci-local/`.

On macOS, Homebrew's LLVM is keg-only. To use it with the Clang presets, add a `CMakeUserPresets.json` that inherits a Clang preset and sets `CMAKE_CXX_COMPILER` to `/opt/homebrew/opt/llvm/bin/clang++`. Homebrew's `openssl@3` is detected automatically.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) for the principles, the
definition of done, and the Developer Certificate of Origin sign-off every commit needs. Discuss
large changes in an issue first.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party components and their
licenses: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Who makes it

Kanhe is made by **Cirraya Limited** (霄矩有限公司), a company in Hong Kong: Business
Registration No. 81117476, Room 18, 2/F, Tuspark, 118 Wai Yip Street, Kwun Tong, Hong Kong.
Write to [kanhe@cirraya.com](mailto:kanhe@cirraya.com); security reports as in
[SECURITY.md](SECURITY.md).

Copyright 2026 Cirraya Limited.

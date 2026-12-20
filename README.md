# DomainTxtAttestor — GenLayer Intelligent Contract primitive

Prove control of a domain **without a trusted backend**.

Every builder who needs "this wallet controls that domain" today runs a
server that checks a DNS TXT record — and everyone else must trust that
server's database. The checker becomes the certifier. `DomainTxtAttestor`
removes the certifier: the check itself happens inside an Intelligent
Contract, under validator consensus.

## How it works

1. The domain owner publishes a TXT record binding the domain to their
   wallet: `genlayer-attest=<wallet address>` (whole record or a
   `;`-separated segment).
2. That same wallet calls `attest(domain, "genlayer-attest=<wallet>")`.
   The contract rejects any call whose token does not name the calling
   wallet (`gl.message.sender_address`), so a stranger who merely reads
   the public TXT record cannot attest a domain they do not control.
3. The leader validator fetches the live TXT set from an authoritative
   DNS-over-HTTPS resolver (Google Public DNS, `dns.google/resolve`) and
   reduces it deterministically: quoted chunks joined with whitespace
   inside quotes preserved exactly (only separators outside quotes are
   discarded), records de-duplicated and sorted, DNS status and the
   DNSSEC **AD** flag kept.
4. Every validator independently re-fetches and must agree on the reduced
   **facts** — status, AD flag, exact record set, token presence, verdict —
   before anything is stored (Equivalence Principle). Validators also
   enforce self-consistency: `verified` must follow from the leader's own
   records. TTLs are deliberately excluded from the agreed facts because
   they tick down between fetches; consensus is over facts, not formatting.
5. The stored attestation is public and queryable forever:
   `is_verified(domain, token)` / `get_attestation(domain, token)`.

No LLM is used anywhere. The non-deterministic input is an authoritative
DNS answer, reduced in code — a verdict here is a fact, not an opinion.

## Why this needs GenLayer

- A deterministic contract cannot read DNS at all.
- A single oracle or backend checker just moves the trust problem: its
  operator becomes the certifier who can lie or be compromised.
- Only validator consensus over an independently re-fetched authoritative
  document makes the attestation trustless and reusable by other contracts.

## Reuse it in your app

Deploy once (or use the Studionet deployment below), then gate on the view:

```python
# In another Intelligent Contract, or from any client:
verified = attestor.is_verified("example.com", "genlayer-attest=0xYourWallet")
```

Use cases: domain-ownership claims, allowlists, anti-sybil gates,
config/feature-flag proofs, "verified publisher" badges.

### Interface

| Method | Type | Notes |
|---|---|---|
| `attest(domain, token)` | write | Fetches + consensus + stores; returns attestation JSON |
| `is_verified(domain, token)` | view | `True` only if a stored attestation verified |
| `get_attestation(domain, token)` | view | Full record: status, AD, records, resolver, attester |
| `get_total_attestations()` | view | Counter |
| `get_purpose()` | view | Self-description |

Token rules: exactly `genlayer-attest=<calling wallet address>` (address case ignored); any other token is rejected before the DNS fetch. Domain rules: plain DNS name
(subdomains and `_dmarc`-style labels allowed).

## Develop

```bash
genvm-lint check contracts/domain_txt_attestor.py   # must pass before submit
python3 tests/test_domain_txt_attestor.py           # stubbed-GenVM unit tests
genlayer network set studionet
genlayer deploy --contract contracts/domain_txt_attestor.py --fees "$(genlayer estimate-fees --json)"
```

## Deployment (Studionet)

- Contract: `0xC0F88DbD97A88Fb97ECAbA5F4fD595B5D2bcE3fc`
- Deploy tx: `0xe103a042ea4030de059ef54fba33974e533a785b08c841383a5bc7ee27cc5e3e` (ACCEPTED)
- Proof: `attest("_dmarc.google.com", "p=reject")` ACCEPTED;
  `is_verified(...)` returns `true`, stored record
  `v=DMARC1; p=reject; rua=mailto:mailauth-reports@google.com`.
- Explorer: https://explorer-studio.genlayer.com/address/0xC0F88DbD97A88Fb97ECAbA5F4fD595B5D2bcE3fc

## Limits, honestly

- One resolver (Google Public DNS). Validators re-fetch independently, so
  no single validator can forge a record set, but resolver-level
  censorship would affect leader and validators alike. A future version
  can cross-check two resolvers and require agreement.
- Attestations are point-in-time: removing the TXT record later does not
  rewrite history. Re-attest to refresh; re-attest to refresh the record.
- Token matching runs on the complete normalised TXT value; only the stored copy is truncated (max 20 records, 512 chars each), so truncation can never fabricate a match.

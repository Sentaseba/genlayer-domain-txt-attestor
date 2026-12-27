# v0.6.0
# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }
import genlayer as gl
from genlayer.types import *
from genlayer.storage import TreeMap
import json

# ---------------------------------------------------------------------------
# DomainTxtAttestor — a reusable Intelligent Contract primitive.
#
# Problem every builder hits: "prove this wallet controls that domain."
# Today the answer is a trusted backend: a server checks a DNS TXT record
# and other contracts/users must trust that server's database. The checker
# becomes the certifier, and the certifier can lie, be compromised, or die.
#
# This primitive removes the certifier. The wallet that controls the
# domain publishes a TXT record binding the domain to its own address,
# `genlayer-attest=<wallet address>`, then that same wallet calls
# attest(domain, "genlayer-attest=<wallet address>"). A token readable
# by everyone proves nothing on its own: the contract rejects any call
# whose token does not name the calling wallet (gl.message.sender_address),
# so a stranger who merely reads the public TXT record cannot attest. The contract reads the live TXT
# set from an authoritative DNS-over-HTTPS resolver (Google Public DNS),
# reduces the answer deterministically (normalise, de-duplicate, sort), and
# GenLayer validators must independently re-fetch and agree on the reduced
# facts — DNS status, DNSSEC AD flag, the exact record set, and whether the
# challenge token is present — before anything is stored. Consensus is over
# facts, never over formatting: TTLs (which tick down between fetches) are
# deliberately excluded from the agreed facts.
#
# Reuse: deploy once, then any app can gate on is_verified(domain, token)
# — domain-ownership claims, allowlists, config proofs, anti-sybil checks —
# without running or trusting an off-chain checker. No LLM is used: the
# non-deterministic input is an authoritative DNS answer, reduced in code.
# ---------------------------------------------------------------------------

DOH_RESOLVER = "https://dns.google/resolve"
TXT_TYPE = 16
MAX_RECORDS = 20
MAX_RECORD_LEN = 512
PURPOSE = (
    "DomainTxtAttestor is a reusable primitive that proves control of a "
    "domain without a trusted backend. Publish "
    "genlayer-attest=<your wallet address> in a DNS TXT record and call "
    "attest(domain, token) from that same wallet; calls whose token does "
    "not name the calling wallet are rejected. GenLayer validators "
    "independently re-fetch the live TXT set from an authoritative "
    "DNS-over-HTTPS resolver and agree on the reduced facts before the "
    "attestation is stored. Other contracts and apps gate on "
    "is_verified(domain, token)."
)


class DomainTxtAttestor(gl.contract.Contract):
    total_attestations: u256
    attestations: TreeMap[str, str]

    def __init__(self):
        self.total_attestations = u256(0)

    # -- validation ---------------------------------------------------------
    def _clean_domain(self, domain: str) -> str:
        d = domain.strip().strip('"').strip("'").strip().lower().rstrip(".")
        return d

    def _valid_domain(self, d: str) -> bool:
        if len(d) < 4 or len(d) > 253 or "." not in d:
            return False
        labels = d.split(".")
        for label in labels:
            if len(label) == 0 or len(label) > 63:
                return False
            if label.startswith("-") or label.endswith("-"):
                return False
            for ch in label:
                if not (ch.isalnum() or ch in "-_"):
                    return False
        tld = labels[-1]
        if len(tld) < 2:
            return False
        for ch in tld:
            if not ch.isalpha():
                return False
        return True

    def _valid_token(self, token: str) -> bool:
        if len(token) < 8 or len(token) > 255:
            return False
        for ch in token:
            if ch in ' \t\n\r"\\':
                return False
        return True

    def _token_bound_to_sender(self, token: str, sender: str) -> bool:
        # Reviewer regression (rejected 20 Dec 2026): a publicly readable
        # token must not let a different wallet attest. The token must
        # name the calling wallet exactly, in the form
        # "genlayer-attest=<sender address>"; address case is ignored,
        # nothing else is. A token with no address, or another wallet's
        # address, is rejected before any DNS fetch.
        prefix = "genlayer-attest="
        if not token.lower().startswith(prefix):
            return False
        named = token[len(prefix):].strip().lower()
        return named == str(sender).strip().lower() and len(named) == 42

    def _key(self, domain: str, token: str) -> str:
        # Address case in the token must not split one binding into
        # several keys (checksummed vs lowercase spellings).
        return domain + "|" + token.lower()

    # -- reduction ----------------------------------------------------------
    def _normalise_record(self, data: str) -> str:
        # DoH returns TXT data as quoted chunks: "\"hello \" \"world\"".
        # Preserve every character inside quotes exactly, including
        # whitespace; discard only the quote marks and the separators
        # between chunks. Erasing inner whitespace would turn the
        # published value "hello world" into "helloworld" and verify a
        # token that was never published.
        # Return the COMPLETE normalised value. Truncation happens only
        # when records are prepared for storage, after token matching:
        # truncating first could cut a longer value at a point that
        # fabricates an "=token" suffix the full value never had.
        text = str(data)
        if '"' not in text:
            return text.strip()
        parts = []
        in_quotes = False
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == "\\" and in_quotes and i + 1 < len(text):
                parts.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quotes = not in_quotes
                i += 1
                continue
            if in_quotes:
                parts.append(ch)
            i += 1
        return "".join(parts)

    def _token_present(self, records, token: str) -> bool:
        # Exact whole-value match only. A suffix/segment match would let
        # an unrelated record such as "notice=genlayer-attest=<caller>"
        # verify a wallet binding the domain never published as its own
        # TXT value (steward rejection, 27 Dec 2026).
        for record in records:
            if record == token:
                return True
        return False

    def _reduce(self, payload, token: str, domain: str = "") -> dict:
        reduced = {
            "status": -1, "ad": False, "records": [],
            "contains_token": False, "verified": False,
        }
        if not isinstance(payload, dict) or "Status" not in payload:
            return reduced
        try:
            status = int(payload.get("Status"))
        except Exception:
            return reduced
        reduced["status"] = status
        reduced["ad"] = payload.get("AD") is True
        records = []
        answers = payload.get("Answer")
        if isinstance(answers, list):
            for answer in answers:
                if not isinstance(answer, dict):
                    continue
                if answer.get("type") != TXT_TYPE:
                    continue
                # Only TXT answers for the queried name itself count.
                # A CNAME target's TXT set is a different name's records
                # and must not attest this domain.
                if domain:
                    ans_name = str(answer.get("name") or "").strip().lower().rstrip(".")
                    if ans_name != domain:
                        continue
                record = self._normalise_record(str(answer.get("data") or ""))
                if record and record not in records:
                    records.append(record)
        records.sort()
        # Match against the complete normalised values first; only the
        # stored copy is truncated to MAX_RECORD_LEN per record.
        reduced["contains_token"] = self._token_present(records, token)
        stored = records[:MAX_RECORDS]
        if reduced["contains_token"] and token not in stored:
            # The record that verified must survive into the stored
            # audit trail even when the TXT set is large.
            stored = [token] + stored[:MAX_RECORDS - 1]
        reduced["records"] = [r[:MAX_RECORD_LEN] for r in stored]
        reduced["verified"] = status == 0 and reduced["contains_token"]
        return reduced

    def _fetch_and_reduce(self, domain: str, token: str) -> dict:
        url = DOH_RESOLVER + "?name=" + domain + "&type=TXT"
        try:
            body = gl.nondet.web.render(url, mode="text")
        except Exception:
            # A failed read proves nothing about the domain.
            return self._reduce(None, token, domain)
        if body is None:
            return self._reduce(None, token, domain)
        try:
            payload = json.loads(str(body))
        except Exception:
            return self._reduce(None, token, domain)
        return self._reduce(payload, token, domain)

    # -- write ---------------------------------------------------------------
    @gl.public.write
    def attest(self, domain: str, token: str) -> str:
        domain = self._clean_domain(domain)
        token = token.strip()
        if not self._valid_domain(domain):
            raise gl.vm.UserError("[EXPECTED] domain must be a plain DNS name")
        if not self._valid_token(token):
            raise gl.vm.UserError(
                "[EXPECTED] token must be 8-255 chars with no spaces or quotes")
        sender = str(gl.message.sender_address)
        if not self._token_bound_to_sender(token, sender):
            raise gl.vm.UserError(
                "[EXPECTED] token must be genlayer-attest=<your wallet "
                "address> and the TXT record must publish that binding; "
                "a token naming another wallet cannot attest")
        key = self._key(domain, token)

        def leader_fn() -> dict:
            return self._fetch_and_reduce(domain, token)

        def validator_fn(leader_result) -> bool:
            if not isinstance(leader_result, gl.vm.Return):
                return False
            data = leader_result.calldata
            if not isinstance(data, dict):
                return False
            if not isinstance(data.get("records"), list):
                return False
            # Self-consistency of the verdict fields. contains_token is
            # matched on complete values before storage truncation, so
            # it cannot be recomputed from the truncated stored records;
            # the independent re-fetch below is what validates it.
            expect_verified = (data.get("status") == 0
                               and data.get("contains_token") is True)
            if data.get("verified") is not expect_verified:
                return False
            # Independent re-fetch: agree on facts, not formatting.
            try:
                mine = self._fetch_and_reduce(domain, token)
            except Exception:
                return False
            for field in ("status", "ad", "records",
                          "contains_token", "verified"):
                if mine.get(field) != data.get(field):
                    return False
            return True

        outcome = gl.vm.run_nondet(leader_fn, validator_fn)
        record = {
            "domain": domain, "token": token,
            "status": outcome["status"], "ad": outcome["ad"],
            "records": outcome["records"],
            "contains_token": outcome["contains_token"],
            "verified": outcome["verified"],
            "resolver": "dns.google",
            "attested_by": sender,
            "bound_sender": sender.lower(),
        }
        record_json = json.dumps(record)
        self.attestations[key] = record_json
        self.total_attestations = self.total_attestations + u256(1)
        return record_json

    # -- views -----------------------------------------------------------------
    @gl.public.view
    def get_attestation(self, domain: str, token: str) -> str:
        key = self._key(self._clean_domain(domain), token.strip())
        try:
            return self.attestations[key]
        except Exception:
            raise gl.vm.UserError(
                "[EXPECTED] No attestation recorded for this domain and token yet")

    @gl.public.view
    def is_verified(self, domain: str, token: str) -> bool:
        key = self._key(self._clean_domain(domain), token.strip())
        try:
            record = json.loads(self.attestations[key])
        except Exception:
            return False
        return record.get("verified") is True

    @gl.public.view
    def get_total_attestations(self) -> u256:
        return self.total_attestations

    @gl.public.view
    def get_purpose(self) -> str:
        return PURPOSE

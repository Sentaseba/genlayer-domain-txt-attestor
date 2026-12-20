"""Stubbed-GenVM tests for DomainTxtAttestor reduction/validation.
Run: python3 tests/test_domain_txt_attestor.py"""
import sys, types, importlib.util, pathlib

gl = types.SimpleNamespace()
class Contract: pass
gl.contract = types.SimpleNamespace(Contract=Contract)
gl.public = types.SimpleNamespace(write=lambda f: f, view=lambda f: f)
gl.vm = types.SimpleNamespace(UserError=Exception, Return=object)
mod = types.ModuleType("genlayer")
mod.__dict__.update(gl.__dict__)
types_mod = types.ModuleType("genlayer.types")
types_mod.u256 = int; types_mod.__all__ = ["u256"]
storage_mod = types.ModuleType("genlayer.storage")
storage_mod.TreeMap = dict
sys.modules["genlayer"] = mod
sys.modules["genlayer.types"] = types_mod
sys.modules["genlayer.storage"] = storage_mod

path = (pathlib.Path(__file__).parent.parent / "contracts"
        / "domain_txt_attestor.py")
spec = importlib.util.spec_from_file_location("dta", path)
dta = importlib.util.module_from_spec(spec); spec.loader.exec_module(dta)
c = dta.DomainTxtAttestor.__new__(dta.DomainTxtAttestor)

payload = {"Status": 0, "AD": True, "Answer": [
    {"name": "example.com.", "type": 16, "TTL": 300,
     "data": "\"v=spf1 -all\""},
    {"name": "example.com.", "type": 16, "TTL": 299,
     "data": "\"gl-verify=abc123token\""},
    {"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"},
    {"name": "example.com.", "type": 16, "TTL": 300,
     "data": "\"v=spf1 -all\""},  # duplicate must collapse
]}
r = c._reduce(payload, "abc123token")
assert r["status"] == 0 and r["ad"] is True
assert r["records"] == ["gl-verify=abc123token", "v=spf1 -all"], r
assert r["contains_token"] is True and r["verified"] is True

r2 = c._reduce(payload, "missing-token")
assert r2["contains_token"] is False and r2["verified"] is False

# Chunked TXT joins; NXDOMAIN / garbage never verifies.
chunked = {"Status": 0, "AD": False, "Answer": [
    {"type": 16, "TTL": 60, "data": "\"gl-verify=abc\" \"123token\""}]}
assert c._reduce(chunked, "abc123token")["verified"] is True
assert c._reduce({"Status": 3}, "abc123token")["verified"] is False
assert c._reduce(None, "abc123token")["status"] == -1
assert c._reduce("garbage", "abc123token")["verified"] is False

assert c._valid_domain("example.com")
assert c._valid_domain("_dmarc.example.co.id")
assert not c._valid_domain("example")
assert not c._valid_domain("exa mple.com")
assert not c._valid_domain("-bad.com")
assert not c._valid_domain("example.c")
assert c._clean_domain(" Example.COM. ") == "example.com"
assert c._valid_token("abc123token")
assert not c._valid_token("short")
assert not c._valid_token("has space token")

# Steward regression (rejected 16 Dec 2026): whitespace inside quoted
# chunks is part of the published value. "hello " + "world" must stay
# "hello world" and must never verify the unpublished token helloworld.
spaced = {"Status": 0, "AD": False, "Answer": [
    {"type": 16, "TTL": 60, "data": "\"hello \" \"world\""}]}
r3 = c._reduce(spaced, "helloworld")
assert r3["records"] == ["hello world"], r3
assert r3["contains_token"] is False and r3["verified"] is False
assert c._normalise_record("\"a  b\" \" c \"") == "a  b c "
# Steward regression (rejected 17 Dec 2026): a multi-chunk TXT value
# longer than 512 chars whose first 512 chars end in "=token" must NOT
# verify that token when the full value continues past it. Matching
# happens on the complete normalised value; truncation is storage-only.
tok = "abc123token"
prefix = "x" * (512 - len("=" + tok))
long_value = prefix + "=" + tok + "TRAILING"
assert len(long_value) > 512 and long_value[:512].endswith("=" + tok)
longp = {"Status": 0, "AD": False, "Answer": [
    {"type": 16, "TTL": 60,
     "data": '"' + long_value[:255] + '" "' + long_value[255:] + '"'}]}
r4 = c._reduce(longp, tok)
assert r4["contains_token"] is False and r4["verified"] is False, r4
assert len(r4["records"][0]) == 512  # stored copy still truncated
# A genuinely published long key=value record still verifies.
real_long = "k" * 600 + "=" + tok
realp = {"Status": 0, "AD": False, "Answer": [
    {"type": 16, "TTL": 60,
     "data": '"' + real_long[:255] + '" "' + real_long[255:] + '"'}]}
assert c._reduce(realp, tok)["verified"] is True
print("OK: 28 checks passed")

# Reviewer regression (rejected 20 Dec 2026): a wallet that did not
# publish the TXT record must not attest with the publicly readable
# token. The token must name the calling wallet exactly.
A = "0x1111111111111111111111111111111111111111"
B = "0x2222222222222222222222222222222222222222"
tok_a = "genlayer-attest=" + A
assert c._token_bound_to_sender(tok_a, A) is True
assert c._token_bound_to_sender(tok_a, B) is False  # stranger replays token
assert c._token_bound_to_sender("abc123token", A) is False  # no address
assert c._token_bound_to_sender("genlayer-attest=", A) is False
# Address case is ignored (checksummed sender, lowercase token and vv).
A_cs = "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa"
assert c._token_bound_to_sender("genlayer-attest=" + A_cs.lower(), A_cs)
assert c._token_bound_to_sender("genlayer-attest=" + A_cs, A_cs.lower())
assert not c._token_bound_to_sender("genlayer-attest=" + A_cs, B)
# Wallet A with the binding published in TXT verifies end to end.
bound = {"Status": 0, "AD": False, "Answer": [
    {"type": 16, "TTL": 60, "data": '"' + tok_a + '"'}]}
assert c._reduce(bound, tok_a)["verified"] is True
# Binding at the end of a multi-chunk >512 value still verifies, and
# the stored copy stays truncated.
long_bound = "k" * 600 + ";" + tok_a
lb = {"Status": 0, "AD": False, "Answer": [
    {"type": 16, "TTL": 60,
     "data": '"' + long_bound[:255] + '" "' + long_bound[255:] + '"'}]}
rlb = c._reduce(lb, tok_a)
assert rlb["verified"] is True and len(rlb["records"][0]) == 512, rlb
print("OK: wallet-binding regression passed")

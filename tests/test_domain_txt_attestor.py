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
print("OK: 20 checks passed")

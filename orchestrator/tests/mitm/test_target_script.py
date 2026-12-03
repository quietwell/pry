"""mitm_target.ps1 — run the REAL script locally against a throwaway cert
store (``CurrentUser\\PRYMITMT<rand>``) and a throwaway registry root under
``HKCU:\\Software\\PryMitmTest``. Never touches ``LocalMachine\\Root``.

Scheduled-task / firewall / ACL / WinHTTP legs are switched off here
(-NoTask -NoFirewall -NoAcl -SkipWinHttp); they are covered by the live
chaos run on the lab VM.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import socket
import subprocess
import threading
import uuid
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

pytestmark = pytest.mark.skipif(
    os.name != "nt" or shutil.which("powershell.exe") is None,
    reason="needs Windows PowerShell 5.1",
)

SCRIPT = (Path(__file__).resolve().parents[2] / "src" / "pry" / "mitm"
          / "target" / "mitm_target.ps1")
UTC = dt.timezone.utc


def _mint(path: Path, *, cn: str, ttl_s: int = 1800, nc: bool = True,
          nc_critical: bool = True, ca: bool = True, pathlen: int | None = 0,
          not_before_off: int = -300) -> str:
    """Write a DER CA cert; return its SHA-1 thumbprint (upper hex)."""
    now = dt.datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "pry lab")])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(seconds=not_before_off))
         .not_valid_after(now + dt.timedelta(seconds=ttl_s + 300))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen if ca else None),
                        critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                        critical=False))
    if nc:
        b = b.add_extension(x509.NameConstraints(
            permitted_subtrees=[x509.DNSName("example.test")],
            excluded_subtrees=None), critical=nc_critical)
    cert = b.sign(key, hashes.SHA256())
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    return cert.fingerprint(hashes.SHA1()).hex().upper()


class Env:
    def __init__(self, tmp: Path):
        tag = uuid.uuid4().hex[:8]
        self.tmp = tmp
        self.root = tmp / "mitm"
        self.store = f"CurrentUser\\PRYMITMT{tag}"
        self.reg = f"HKCU:\\Software\\PryMitmTest\\{tag}"
        self.sid = uuid.uuid4().hex[:12] + "-aaaa"
        self.s8 = self.sid[:8]
        self.cert = tmp / "ca.cer"
        self.thumb = ""
        self.port = 0
        self._srv: socket.socket | None = None

    # -- fake proxy ------------------------------------------------------
    def proxy_up(self) -> None:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(16)
        self.port = s.getsockname()[1]
        self._srv = s

        def loop():
            while self._srv is not None:
                try:
                    c, _ = s.accept()
                    c.close()
                except OSError:
                    return
        threading.Thread(target=loop, daemon=True).start()

    def proxy_down(self) -> None:
        if self._srv is not None:
            srv, self._srv = self._srv, None
            srv.close()

    def mint(self, **kw) -> None:
        kw.setdefault("cn", f"PRY-MITM-{self.s8}")
        self.thumb = _mint(self.cert, **kw)

    # -- running the script ---------------------------------------------
    def common(self) -> list[str]:
        return ["-Root", str(self.root), "-CertStore", self.store,
                "-ProxyRegRoot", f"{self.reg}\\Inet",
                "-PolicyRegRoot", f"{self.reg}\\Policy",
                "-WinHttpRegPath", f"{self.reg}\\Conn",
                "-UserHiveRoot", f"{self.reg}\\Users",
                "-NoTask", "-NoFirewall", "-NoAcl", "-SkipWinHttp"]

    def run(self, action: str, *extra: str, check_rc: bool = True) -> dict:
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive",
               "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT),
               "-Action", action, *self.common(), *extra]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        lines = [ln for ln in p.stdout.splitlines() if ln.strip().startswith("{")]
        assert lines, f"no JSON from script rc={p.returncode}\n{p.stdout}\n{p.stderr}"
        if check_rc:
            assert p.returncode == 0, p.stdout + p.stderr
        out = json.loads(lines[-1])
        out["_rc"] = p.returncode
        return out

    def begin(self, *extra: str, ttl: int = 1800, **kw) -> dict:
        return self.run("begin", "-SessionId", self.sid, "-CertPath", str(self.cert),
                        "-ProxyHost", "127.0.0.1", "-ProxyPort", str(self.port),
                        "-TtlSeconds", str(ttl), *extra, **kw)

    def end(self, *extra: str) -> dict:
        return self.run("end", "-SessionId", self.sid, *extra)

    # -- direct readers via PowerShell -----------------------------------
    def ps(self, code: str) -> str:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", code],
                           capture_output=True, text=True, timeout=60)
        return p.stdout.strip()

    def store_thumbs(self) -> list[str]:
        p, n = self.store.split("\\")
        out = self.ps(
            f"$s=New-Object Security.Cryptography.X509Certificates.X509Store('{n}','{p}');"
            "$s.Open('ReadOnly');$s.Certificates|%{$_.Thumbprint};$s.Close()")
        return [x.strip().upper() for x in out.splitlines() if x.strip()]

    def reg_get(self, sub: str, name: str):
        out = self.ps(f"(Get-ItemProperty -LiteralPath '{self.reg}\\{sub}' -Name '{name}' "
                      f"-ErrorAction SilentlyContinue).'{name}'")
        return out or None

    def reg_set(self, sub: str, name: str, value, kind: str) -> None:
        v = f"'{value}'" if kind == "String" else str(value)
        self.ps(f"if(-not(Test-Path -LiteralPath '{self.reg}\\{sub}')){{"
                f"New-Item -Path '{self.reg}\\{sub}' -Force|Out-Null}};"
                f"New-ItemProperty -LiteralPath '{self.reg}\\{sub}' -Name '{name}' "
                f"-Value {v} -PropertyType {kind} -Force|Out-Null")

    def cleanup(self) -> None:
        self.proxy_down()
        p, n = self.store.split("\\")
        self.ps(f"$s=New-Object Security.Cryptography.X509Certificates.X509Store('{n}','{p}');"
                "$s.Open('ReadWrite');foreach($c in @($s.Certificates)){$s.Remove($c)};$s.Close();"
                f"Remove-Item -LiteralPath '{self.reg}' -Recurse -Force -ErrorAction SilentlyContinue")


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    e.proxy_up()
    e.mint()
    yield e
    e.cleanup()


def step(res: dict, name: str) -> dict:
    return next(s for s in res["steps"] if s["name"] == name)


def now_plus(seconds: int) -> str:
    return (dt.datetime.now(UTC) + dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ begin/end

def test_begin_end_roundtrip_restores_registry_and_removes_cert(env):
    env.reg_set("Inet", "ProxyEnable", 0, "DWord")
    env.reg_set("Inet", "ProxyServer", "old.proxy:3128", "String")
    r = env.begin()
    assert r["ok"] and r["state"] == "active", r
    assert env.thumb in env.store_thumbs()
    assert env.reg_get("Inet", "ProxyEnable") == "1"
    assert env.reg_get("Inet", "ProxyServer") == f"127.0.0.1:{env.port}"
    assert env.reg_get("Policy", "ProxySettingsPerUser") == "0"
    assert r["thumbprint"] == env.thumb
    a = env.run("audit")
    assert a["info"]["journal"] is not None and a["clean"] is False
    e = env.end()
    assert e["ok"] and e["state"] == "clean" and not e["residue"], e
    assert env.thumb not in env.store_thumbs()
    assert env.reg_get("Inet", "ProxyEnable") == "0"
    assert env.reg_get("Inet", "ProxyServer") == "old.proxy:3128"
    assert env.reg_get("Policy", "ProxySettingsPerUser") is None
    a = env.run("audit")
    assert a["residue"] == [] and a["clean"] is True, a


def test_prior_absent_values_are_removed_again(env):
    r = env.begin()
    assert r["ok"], r
    e = env.end()
    assert e["ok"] and not e["residue"], e
    assert env.reg_get("Inet", "ProxyServer") is None
    assert env.reg_get("Inet", "ProxyEnable") is None


def test_end_is_idempotent(env):
    env.begin()
    assert env.end()["state"] == "clean"
    again = env.end()
    assert again["ok"] is True and again["residue"] == []


def test_second_begin_refused_while_active(env):
    assert env.begin()["ok"]
    other = Env(env.tmp)
    other.root, other.store, other.reg, other.port = env.root, env.store, env.reg, env.port
    other.cert = env.tmp / "ca2.cer"
    other.mint()
    r = other.begin()
    assert r["ok"] is False and "already_active" in r["residue"]
    assert other.thumb not in env.store_thumbs()
    assert env.end()["ok"]


# --------------------------------------------------------------- CA guard

@pytest.mark.parametrize("kw,needle", [
    ({"cn": "Evil Root"}, "subject must start"),
    ({"nc": False}, "no NameConstraints"),
    ({"nc_critical": False}, "not critical"),
    ({"ca": False, "pathlen": None}, "not a CA"),
    ({"pathlen": 2}, "pathlen must be 0"),
    ({"ttl_s": 999_999}, "validity exceeds max ttl"),
    ({"ttl_s": -1000, "not_before_off": -5000}, "already expired"),
])
def test_ca_guard_refuses_bad_roots(env, kw, needle):
    env.mint(**kw)
    r = env.begin()
    assert r["ok"] is False, r
    assert needle in step(r, "ca_guard")["detail"]
    assert env.thumb not in env.store_thumbs()
    assert env.reg_get("Inet", "ProxyServer") is None


def test_ca_guard_subject_must_match_session(env):
    env.mint(cn="PRY-MITM-deadbeef")
    r = env.begin()
    assert r["ok"] is False and "does not match session" in step(r, "ca_guard")["detail"]


def test_preflight_unreachable_installs_nothing(env):
    env.proxy_down()
    r = env.begin()
    assert r["ok"] is False
    assert step(r, "preflight")["ok"] is False
    assert env.thumb not in env.store_thumbs()
    assert not (env.root / "session.json").exists()


def test_ttl_over_cap_refused(env):
    r = env.run("begin", "-SessionId", env.sid, "-CertPath", str(env.cert),
                "-ProxyHost", "127.0.0.1", "-ProxyPort", str(env.port),
                "-TtlSeconds", "99999", check_rc=False)
    assert r["ok"] is False


# ----------------------------------------------------- failure injection

@pytest.mark.parametrize("point", ["journal_arming", "capture_proxy", "import_ca",
                                   "apply_proxy", "journal_active"])
def test_begin_rolls_back_at_every_failure_point(env, point):
    env.reg_set("Inet", "ProxyEnable", 0, "DWord")
    r = env.begin("-FailAt", point)
    assert r["ok"] is False and r["state"] == "rolled_back", r
    assert any(s["name"] == "begin_failed" and point in s["detail"] for s in r["steps"])
    assert r["residue"] == [], r
    assert env.thumb not in env.store_thumbs()
    assert env.reg_get("Inet", "ProxyEnable") == "0"
    assert env.reg_get("Inet", "ProxyServer") is None
    assert env.reg_get("Policy", "ProxySettingsPerUser") is None
    assert env.run("audit")["residue"] == []


# ------------------------------------------------------------------ drift

def test_proxy_drift_is_reported_and_not_overwritten(env):
    env.begin()
    env.reg_set("Inet", "ProxyServer", "someone.else:9999", "String")
    e = env.end()
    assert "proxy_drift:ProxyServer" in e["residue"], e
    assert env.reg_get("Inet", "ProxyServer") == "someone.else:9999"
    assert env.thumb not in env.store_thumbs()
    assert e["state"] == "clean"       # drift is reported, not retried forever


# -------------------------------------------------------------------- tick

def test_tick_reachable_refreshes_lease(env):
    env.begin()
    t = env.run("tick", "-SessionId", env.sid)
    assert t["state"] == "active" and t["ok"]
    assert env.thumb in env.store_thumbs()
    env.end()


def test_tick_expired_tears_down(env):
    env.begin(ttl=60)
    t = env.run("tick", "-SessionId", env.sid, "-NowUtc", now_plus(3600))
    assert t["state"] == "clean" and t["reason"] == "expired", t
    assert env.thumb not in env.store_thumbs()
    assert env.run("audit")["residue"] == []


def test_tick_unreachable_proxy_waits_out_grace_then_tears_down(env):
    env.begin()
    env.proxy_down()
    first = env.run("tick", "-SessionId", env.sid)
    assert first["state"] == "active"                      # grace timer starts
    assert env.thumb in env.store_thumbs()
    inside = env.run("tick", "-SessionId", env.sid, "-NowUtc", now_plus(30))
    assert inside["state"] == "active"                     # still within 120s
    late = env.run("tick", "-SessionId", env.sid, "-NowUtc", now_plus(200))
    assert late["state"] == "clean" and late["reason"] == "proxy_unreachable", late
    assert env.thumb not in env.store_thumbs()
    assert env.reg_get("Inet", "ProxyServer") is None


def test_tick_proxy_recovery_resets_grace(env):
    env.begin()
    port = env.port
    env.proxy_down()
    env.run("tick", "-SessionId", env.sid)                 # timer starts
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    try:
        ok = env.run("tick", "-SessionId", env.sid)
        assert ok["state"] == "active"
    finally:
        srv.close()
    env.proxy_down()
    env.end()


def test_tick_without_journal_uses_task_arguments(env):
    env.begin()
    for f in env.root.glob("session.json*"):
        f.unlink()
    t = env.run("tick", "-SessionId", env.sid, "-Thumbprint", env.thumb,
                "-ProxyHost", "127.0.0.1", "-ProxyPort", str(env.port))
    assert env.thumb not in env.store_thumbs(), t
    # journal lost -> proxy pointed at our endpoint -> fail open (disabled)
    assert env.reg_get("Inet", "ProxyEnable") == "0"
    assert env.reg_get("Inet", "ProxyServer") is None


def test_journal_highest_valid_seq_wins_and_survives_newest_slot_loss(env):
    env.begin()
    env.run("tick", "-SessionId", env.sid)
    env.run("tick", "-SessionId", env.sid)
    seq1 = env.run("audit")["info"]["journal"]["seq"]
    env.run("tick", "-SessionId", env.sid)
    seq2 = env.run("audit")["info"]["journal"]["seq"]
    assert seq2 > seq1
    a, b = env.root / "session.json", env.root / "session.json.b"
    newest = a if json.loads(a.read_text())["body"] and \
        json.loads(json.loads(a.read_text())["body"])["seq"] == seq2 else b
    newest.write_text("garbage")                           # newest slot unreadable
    j = env.run("audit")["info"]["journal"]
    assert j["seq"] < seq2 and j["session_id"] == env.sid  # older valid slot used
    e = env.end()
    assert e["state"] == "clean"
    assert env.thumb not in env.store_thumbs()


# ------------------------------------------------------------------ sweep

def test_sweep_removes_orphan_certs_without_guessing_proxy(env):
    env.reg_set("Inet", "ProxyEnable", 1, "DWord")
    env.reg_set("Inet", "ProxyServer", "mystery:1", "String")
    p, n = env.store.split("\\")
    env.ps(f"$c=New-Object Security.Cryptography.X509Certificates.X509Certificate2('{env.cert}');"
           f"$s=New-Object Security.Cryptography.X509Certificates.X509Store('{n}','{p}');"
           "$s.Open('ReadWrite');$s.Add($c);$s.Close()")
    assert env.thumb in env.store_thumbs()
    r = env.run("sweep")
    assert env.thumb not in env.store_thumbs()
    assert "proxy_unknown_owner" in r["residue"], r
    assert env.reg_get("Inet", "ProxyServer") == "mystery:1"          # untouched


def test_connection_blob_is_set_marked_and_restored_byte_for_byte(env):
    # T0 (live, 2026-11-30): WinINet only honours the binary
    # Connections\DefaultConnectionSettings blob under machine-wide policy.
    prior = "70,0,0,0,2,0,0,0,9,0,0,0," + ",".join(["0"] * 44)
    env.ps(f"New-Item -Path '{env.reg}\\Conn' -Force|Out-Null;"
           f"New-ItemProperty -LiteralPath '{env.reg}\\Conn' -Name DefaultConnectionSettings "
           f"-Value ([byte[]]({prior})) -PropertyType Binary -Force|Out-Null")
    before = env.ps(f"((Get-ItemProperty -LiteralPath '{env.reg}\\Conn').DefaultConnectionSettings) -join ','")
    assert env.begin()["ok"]
    now = env.ps(f"((Get-ItemProperty -LiteralPath '{env.reg}\\Conn').DefaultConnectionSettings) -join ','")
    raw = bytes(int(x) for x in now.split(","))
    assert raw[0] == 0x46 and int.from_bytes(raw[4:8], "little") == 3      # counter bumped
    assert int.from_bytes(raw[8:12], "little") == 3                         # direct|proxy
    assert f"127.0.0.1:{env.port}".encode() in raw and b"pry-mitm-" in raw   # server + marker
    assert env.end()["ok"]
    assert env.ps(f"((Get-ItemProperty -LiteralPath '{env.reg}\\Conn').DefaultConnectionSettings) -join ','") == before


def test_sweep_without_journal_fails_open_on_our_marked_proxy(env):
    assert env.begin()["ok"]
    for f in env.root.glob("session.json*"):
        f.unlink()
    a = env.run("audit")
    assert "proxy_ours_present" in a["residue"], a
    r = env.run("sweep")
    assert env.thumb not in env.store_thumbs()
    assert "proxy_prior_unknown_disabled" in r["residue"], r
    assert env.reg_get("Inet", "ProxyEnable") == "0"
    assert env.reg_get("Inet", "ProxyServer") is None
    assert env.reg_get("Policy", "ProxySettingsPerUser") is None
    assert env.reg_get("Conn", "DefaultConnectionSettings") is None
    assert env.run("audit")["residue"] == []


def test_sweep_leaves_a_foreign_proxy_alone(env):
    env.reg_set("Inet", "ProxyEnable", 1, "DWord")
    env.reg_set("Inet", "ProxyServer", "corp:8080", "String")
    env.ps(f"New-Item -Path '{env.reg}\\Conn' -Force|Out-Null;"
           f"New-ItemProperty -LiteralPath '{env.reg}\\Conn' -Name DefaultConnectionSettings "
           f"-Value ([byte[]](70,0,0,0,1,0,0,0,3,0,0,0,8,0,0,0,99,111,114,112,58,56,48,56,0,0,0,0,0,0,0,0)) "
           "-PropertyType Binary -Force|Out-Null")
    r = env.run("sweep")
    assert "proxy_prior_unknown_disabled" not in r["residue"], r
    assert env.reg_get("Inet", "ProxyServer") == "corp:8080"
    assert env.reg_get("Conn", "DefaultConnectionSettings") is not None


def test_audit_reports_the_machines_ipv4_addresses(env):
    a = env.run("audit")
    ips = a["info"]["ipv4"]
    assert isinstance(ips, list) and ips, a
    assert all(not ip.startswith(("127.", "169.254.")) for ip in ips)


def test_sweep_on_clean_machine_is_quiet(env):
    r = env.run("sweep")
    assert r["ok"] and r["residue"] == []


# ------------------------------------------------------------------ renew

def test_renew_extends_but_never_beyond_ca_validity(env):
    env.mint(ttl_s=900)                                  # CA good for ~20 min
    env.begin(ttl=300)
    ok = env.run("renew", "-SessionId", env.sid, "-TtlSeconds", "600")
    assert ok["ok"] and ok["expires_utc"] > now_plus(500)
    bad = env.run("renew", "-SessionId", env.sid, "-TtlSeconds", "7200")
    assert bad["ok"] is False and "outlive the CA" in step(bad, "renew")["detail"]
    env.end()


def test_renew_without_session_fails(env):
    r = env.run("renew", "-SessionId", env.sid, "-TtlSeconds", "60")
    assert r["ok"] is False


# ------------------------------------------------------------- arg checks

def test_bad_arguments_rejected(env):
    r = env.run("begin", "-SessionId", "x; calc", "-CertPath", str(env.cert),
                "-ProxyHost", "127.0.0.1", "-ProxyPort", str(env.port), check_rc=False)
    assert r["ok"] is False and r["_rc"] != 0
    r = env.run("begin", "-SessionId", env.sid, "-CertPath", str(env.cert),
                "-ProxyHost", "evil host;rm", "-ProxyPort", "1", check_rc=False)
    assert r["ok"] is False

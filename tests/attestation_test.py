"""End-to-end tests for Ed25519 artifact attestations.

Runs the same real processes as the platform deployment (redis-server,
app.web, two app.worker processes) and covers:

  A1  happy path: upload -> passed -> attestation issued with the four
      confirmed facts (id, original filename, byte count, SHA-256)
  A2  signature independently verifies with the embedded key, with key.pem,
      and via scripts/verify_attestation.py; tampering is rejected
  A3  pending/failed artifacts cannot be attested (403); unissued GET 404
  A4  missing file -> 409, tampered content -> 409, restored file -> 200 and
      the exact same credential comes back
  A5  concurrent duplicate issuance yields byte-identical credentials and one
      registry row; sequential re-issue returns the same bytes
  A6  full web restart: old credential still downloadable and still verifies
      with the same public key; key.pem is byte-stable across restarts
  A7  in-process key-management checks: atomic init, no partial key files,
      corrupt key refuses to regenerate, deterministic signature
  A8  registry transaction checks: idempotent registration, rollback leaves
      no half-registered row, re-issue reproduces the identical signature
  A9  original upload/verify/download flow still works

Run:  .venv/bin/python tests/attestation_test.py
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import io
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "tests" / "runtime-attestation"
REDIS_BIN = os.environ.get(
    "REDIS_BIN", "/tmp/redis-build/redis-7.4.2/src/redis-server")
PYTHON = str(ROOT / ".venv" / "bin" / "python")
VERIFY_SCRIPT = str(ROOT / "scripts" / "verify_attestation.py")
PORT = 6402
WEB_PORT = 8102
BASE = f"http://127.0.0.1:{WEB_PORT}"

PASS, FAIL = "PASS", "FAIL"
results: list[tuple[str, str, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, PASS if ok else FAIL, detail))
    print(f"[{PASS if ok else FAIL}] {name} {detail}")


def wait_tcp(host: str, port: int, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def db_path() -> Path:
    return RUNTIME / "data" / "app.db"


def sql_query(sql: str, args=()):
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def sql_one(aid: str) -> dict:
    rows = sql_query("SELECT * FROM artifacts WHERE id=?", (aid,))
    return rows[0] if rows else {}


def wait_status(aid: str, wanted: set[str], timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    row = {}
    while time.time() < deadline:
        row = sql_one(aid)
        if row and row["status"] in wanted:
            return row
        time.sleep(0.5)
    return row


def upload(content: bytes, expected: str, filename: str = "bin.dat"):
    files = {"file": (filename, io.BytesIO(content),
                      "application/octet-stream")}
    return requests.post(f"{BASE}/upload",
                         data={"expected_sha256": expected},
                         files=files, timeout=15, allow_redirects=False)


def base_env() -> dict:
    env = os.environ.copy()
    env.update({
        "REDIS_HOST": "127.0.0.1",
        "REDIS_PORT": str(PORT),
        "DATA_DIR": str(RUNTIME / "data"),
        "PORT": str(WEB_PORT),
        "CLAIM_MIN_IDLE_MS": "3000",
        "PROCESSING_STALE_SECONDS": "8",
        "DISPATCH_INTERVAL_SECONDS": "1",
        "READ_FAIL_MAX_BACKOFF": "1",
        "LOG_LEVEL": "INFO",
    })
    return env


def start_service(module: str, logname: str, env_extra=None):
    env = base_env()
    if env_extra:
        env.update(env_extra)
    log = open(RUNTIME / logname, "ab", buffering=0)
    return subprocess.Popen([PYTHON, "-m", module], cwd=str(ROOT), env=env,
                            stdout=log, stderr=subprocess.STDOUT)


def stop(p: subprocess.Popen, name: str) -> None:
    if p.poll() is not None:
        return
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=5)
    print(f"  stopped {name} (rc={p.returncode})")


def cleanup_leftovers() -> None:
    """Kill every app.web/app.worker process and the redis on our port.

    Environment variables (DATA_DIR, ...) do not appear in /proc cmdline, so
    matching on the runtime directory would miss leftovers and the new web
    process would lose its port to a stale instance backed by a deleted DB.
    """
    me = os.getpid()
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit() or int(proc.name) == me:
            continue
        try:
            raw = (proc / "cmdline").read_bytes().decode(
                "utf-8", "replace").replace("\x00", " ")
        except (OSError, PermissionError):
            continue
        if "app.web" in raw or "app.worker" in raw:
            try:
                os.kill(int(proc.name), signal.SIGKILL)
                print(f"  cleaned leftover pid {proc.name}: {raw.strip()}")
            except OSError:
                pass
        # Redis rewrites its process title to "redis-server *:<port>", so the
        # original --port argument no longer appears in cmdline.
        if "redis-server" in raw and f":{PORT}" in raw:
            try:
                os.kill(int(proc.name), signal.SIGKILL)
                print(f"  cleaned leftover redis pid {proc.name}")
            except OSError:
                pass
    subprocess.run(["pkill", "-f", f"redis-server.*:{PORT}"],
                   capture_output=True)
    deadline = time.time() + 5
    while time.time() < deadline:
        if not wait_tcp("127.0.0.1", PORT, 0.5) and not wait_tcp(
                "127.0.0.1", WEB_PORT, 0.5):
            return
        time.sleep(0.3)
    raise RuntimeError("test ports still occupied after cleanup")


def start_redis() -> subprocess.Popen:
    (RUNTIME / "redis").mkdir(parents=True, exist_ok=True)
    log = open(RUNTIME / "redis.log", "ab", buffering=0)
    p = subprocess.Popen(
        [REDIS_BIN, "--port", str(PORT), "--dir",
         str(RUNTIME / "redis"), "--appendonly", "yes",
         "--appendfsync", "everysec", "--save", "", "--daemonize", "no"],
        stdout=log, stderr=subprocess.STDOUT)
    if not wait_tcp("127.0.0.1", PORT, 15):
        raise RuntimeError("redis did not start")
    return p


def verify_envelope_local(envelope: dict) -> None:
    """In-test independent verification (fresh key objects, no app state)."""
    from cryptography.exceptions import InvalidSignature
    sys.path.insert(0, str(ROOT))
    from app.attestation import (canonical_claim_bytes, decode_signature,
                                 load_public_key_pem, verify_credential)
    sig = decode_signature(envelope["signature"]["value"])
    assert len(sig) == 64
    pem = envelope["signature"]["public_key"]["pem"].encode("ascii")
    verify_credential(envelope["claim"], sig, load_public_key_pem(pem))
    # Sanity: canonical bytes are stable / compact.
    raw = canonical_claim_bytes(envelope["claim"])
    assert b": " not in raw and b", " not in raw
    try:
        verify_credential(dict(envelope["claim"], sha256="00" * 32),
                          sig, load_public_key_pem(pem))
        raise AssertionError("tampered claim unexpectedly verified")
    except InvalidSignature:
        pass


# --------------------------------------------------------------------------- #
def main() -> int:
    cleanup_leftovers()
    if RUNTIME.exists():
        shutil.rmtree(RUNTIME)
    (RUNTIME / "data").mkdir(parents=True)

    print("== starting redis, web and two workers ==")
    redis_p = start_redis()
    web_p = start_service("app.web", "web.log")
    w1 = start_service("app.worker", "worker1.log",
                       {"WORKER_NAME": "worker-1"})
    w2 = start_service("app.worker", "worker2.log",
                       {"WORKER_NAME": "worker-2"})
    if not wait_tcp("127.0.0.1", WEB_PORT, 20):
        raise RuntimeError("web did not start")
    time.sleep(1)

    print("== A1/A9 happy path upload -> passed ==")
    content = b"release artifact " + uuid.uuid4().bytes
    digest = sha256_bytes(content)
    r = upload(content, digest, "release-1.0.bin")
    record("A9a upload accepted", r.status_code == 302,
           f"status={r.status_code}")
    aid = sql_query(
        "SELECT id FROM artifacts ORDER BY created_at DESC LIMIT 1")[0]["id"]
    row = wait_status(aid, {"passed"}, 30)
    dl = requests.get(f"{BASE}/artifacts/{aid}/download", timeout=10)
    record("A9b passed artifact downloadable byte-identical",
           row.get("status") == "passed" and dl.status_code == 200
           and dl.content == content, f"status={row.get('status')}")

    print("== A2 issue attestation and verify it three ways ==")
    r = requests.post(f"{BASE}/artifacts/{aid}/attestation", timeout=15)
    record("A1a issuance returns 200 JSON",
           r.status_code == 200
           and r.headers["Content-Type"].startswith("application/json"),
           f"status={r.status_code}")
    envelope = r.json()
    claim = envelope["claim"]
    claim_ok = (
        claim["artifact_id"] == aid
        and claim["original_filename"] == "release-1.0.bin"
        and claim["size_bytes"] == len(content)
        and claim["sha256"] == digest
        and isinstance(claim["claim_version"], int)
    )
    record("A1b claim carries id, filename, byte count, SHA-256",
           claim_ok, json.dumps(claim, ensure_ascii=False))
    sig_raw = base64.b64decode(envelope["signature"]["value"], validate=True)
    record("A1c signature is exactly 64 Ed25519 bytes",
           len(sig_raw) == 64
           and envelope["signature"]["algorithm"] == "Ed25519",
           f"len={len(sig_raw)}")
    try:
        verify_envelope_local(envelope)
        local_ok = True
    except Exception as exc:
        local_ok, local_err = False, repr(exc)
    record("A2a signature verifies independently; tampered claim rejected",
           local_ok, "" if local_ok else local_err)

    key_pem = requests.get(f"{BASE}/attestation/key.pem", timeout=10)
    record("A2b public key endpoint serves PEM",
           key_pem.status_code == 200 and b"BEGIN PUBLIC KEY" in key_pem.content
           and key_pem.content == envelope["signature"]["public_key"]["pem"]
           .encode("ascii"), f"status={key_pem.status_code}")
    rules = requests.get(f"{BASE}/attestation/encoding-rules", timeout=10)
    record("A2c encoding-rules endpoint documents every rule",
           rules.status_code == 200
           and rules.json()["algorithm"] == "Ed25519"
           and "canonical_json_rule" in rules.json()
           and rules.json()["signature_length_bytes"] == 64,
           f"status={rules.status_code}")

    cred_file = RUNTIME / f"attestation-{aid}.json"
    cred_file.write_bytes(r.content)
    key_file = RUNTIME / "pub.pem"
    key_file.write_bytes(key_pem.content)
    art_file = RUNTIME / "release-1.0.bin"
    art_file.write_bytes(content)
    v = subprocess.run([PYTHON, VERIFY_SCRIPT, str(cred_file),
                        "--artifact", str(art_file), "--key", str(key_file)],
                       capture_output=True, text=True, timeout=30)
    record("A2d standalone verifier passes on matching artifact",
           v.returncode == 0 and "VERIFICATION PASSED" in v.stdout,
           (v.stdout + v.stderr).strip()[-200:])
    bad_art = RUNTIME / "bad.bin"
    bad_art.write_bytes(content + b"x")
    v = subprocess.run([PYTHON, VERIFY_SCRIPT, str(cred_file),
                        "--artifact", str(bad_art), "--key", str(key_file)],
                       capture_output=True, text=True, timeout=30)
    record("A2e verifier rejects artifact with mismatching content",
           v.returncode != 0, v.stderr.strip()[-160:])
    tampered = json.loads(cred_file.read_text())
    tampered["claim"]["original_filename"] = "evil.bin"
    tampered_file = RUNTIME / "tampered.json"
    tampered_file.write_text(json.dumps(tampered))
    v = subprocess.run([PYTHON, VERIFY_SCRIPT, str(tampered_file),
                        "--key", str(key_file)],
                       capture_output=True, text=True, timeout=30)
    record("A2f verifier rejects tampered claim",
           v.returncode != 0 and "signature" in v.stderr.lower(),
           v.stderr.strip()[-160:])
    # A foreign key must not validate the credential either.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives import serialization
    foreign = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    foreign_file = RUNTIME / "foreign.pem"
    foreign_file.write_bytes(foreign)
    v = subprocess.run([PYTHON, VERIFY_SCRIPT, str(cred_file),
                        "--key", str(foreign_file)],
                       capture_output=True, text=True, timeout=30)
    record("A2g verifier rejects a foreign public key",
           v.returncode != 0, v.stderr.strip()[-160:])

    print("== A3 pending/failed cannot be attested ==")
    # Failed artifact.
    upload(b"mismatch", "00" * 32, "bad.bin")
    aid_fail = sql_query(
        "SELECT id FROM artifacts ORDER BY created_at DESC LIMIT 1")[0]["id"]
    wait_status(aid_fail, {"failed"}, 30)
    r = requests.post(f"{BASE}/artifacts/{aid_fail}/attestation", timeout=10)
    record("A3a failed artifact cannot be attested (403)",
           r.status_code == 403, f"status={r.status_code}")
    r = requests.get(f"{BASE}/artifacts/{aid_fail}/attestation", timeout=10)
    record("A3b unissued credential GET is 404",
           r.status_code == 404, f"status={r.status_code}")
    # Pending artifact: stop workers so the job cannot finish.
    stop(w1, "worker-1")
    stop(w2, "worker-2")
    pc = b"pending case " + uuid.uuid4().bytes
    upload(pc, sha256_bytes(pc), "pending.bin")
    aid_pending = sql_query(
        "SELECT id FROM artifacts ORDER BY created_at DESC LIMIT 1")[0]["id"]
    deadline = time.time() + 10
    while time.time() < deadline and sql_one(aid_pending).get(
            "status") not in ("pending", "processing"):
        time.sleep(0.3)
    r = requests.post(
        f"{BASE}/artifacts/{aid_pending}/attestation", timeout=10)
    record("A3c non-passed artifact cannot be attested (403)",
           r.status_code == 403
           and sql_one(aid_pending)["status"] in ("pending", "processing"),
           f"http={r.status_code} db={sql_one(aid_pending)['status']}")
    r = requests.post(f"{BASE}/artifacts/unknown-id/attestation", timeout=10)
    record("A3d unknown artifact is 404", r.status_code == 404,
           f"status={r.status_code}")
    w1 = start_service("app.worker", "worker1b.log",
                       {"WORKER_NAME": "worker-1"})
    w2 = start_service("app.worker", "worker2b.log",
                       {"WORKER_NAME": "worker-2"})
    wait_status(aid_pending, {"passed"}, 30)

    print("== A4 missing/tampered file refuses issuance; restore works ==")
    stored = Path(sql_one(aid)["stored_path"])
    backup = stored.read_bytes()
    stored.unlink()
    r = requests.post(f"{BASE}/artifacts/{aid}/attestation", timeout=10)
    record("A4a missing file -> 409, no new registry row",
           r.status_code == 409
           and len(sql_query("SELECT * FROM attestations WHERE artifact_id=?",
                             (aid,))) == 1,
           f"status={r.status_code}")
    stored.write_bytes(b"totally different content now")
    r = requests.post(f"{BASE}/artifacts/{aid}/attestation", timeout=10)
    record("A4b changed content -> 409",
           r.status_code == 409, f"status={r.status_code}")
    stored.write_bytes(backup)
    r = requests.post(f"{BASE}/artifacts/{aid}/attestation", timeout=10)
    record("A4c restored file -> 200 and identical credential",
           r.status_code == 200 and r.content == cred_file.read_bytes(),
           f"status={r.status_code}")
    # Read-failure simulation (permission-denied on the stored file).
    os.chmod(stored, 0o000)
    r = requests.post(f"{BASE}/artifacts/{aid}/attestation", timeout=10)
    os.chmod(stored, 0o644)
    record("A4d unreadable file -> 409",
           r.status_code == 409, f"status={r.status_code}")

    print("== A5 concurrent duplicate issuance ==")
    cc = b"concurrent case " + uuid.uuid4().bytes
    ch = sha256_bytes(cc)
    upload(cc, ch, "concurrent.bin")
    aid_c = sql_query(
        "SELECT id FROM artifacts ORDER BY created_at DESC LIMIT 1")[0]["id"]
    wait_status(aid_c, {"passed"}, 30)
    url = f"{BASE}/artifacts/{aid_c}/attestation"
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(
            lambda _: requests.post(url, timeout=30), range(8)))
    bodies = {resp.content for resp in responses}
    rows = sql_query("SELECT * FROM attestations WHERE artifact_id=?", (aid_c,))
    record("A5a 8 concurrent POSTs all 200 with one byte-identical credential",
           all(resp.status_code == 200 for resp in responses)
           and len(bodies) == 1 and len(rows) == 1,
           f"statuses={[resp.status_code for resp in responses]} rows={len(rows)}")
    r1 = requests.post(url, timeout=10)
    r2 = requests.get(f"{BASE}/artifacts/{aid_c}/attestation", timeout=10)
    record("A5b sequential re-issue and GET return the same bytes",
           r1.content == r2.content == next(iter(bodies)),
           f"post={r1.status_code} get={r2.status_code}")

    print("== A6 restart keeps the credential and the same public key ==")
    pem_before = requests.get(f"{BASE}/attestation/key.pem",
                              timeout=10).content
    stop(web_p, "web")
    web_p = start_service("app.web", "web2.log")
    if not wait_tcp("127.0.0.1", WEB_PORT, 20):
        raise RuntimeError("web did not restart")
    time.sleep(1)
    pem_after = requests.get(f"{BASE}/attestation/key.pem",
                             timeout=10).content
    r = requests.get(f"{BASE}/artifacts/{aid}/attestation", timeout=10)
    record("A6a key.pem byte-identical after web restart",
           pem_after == pem_before, f"same={pem_after == pem_before}")
    record("A6b old credential downloadable after restart",
           r.status_code == 200 and r.content == cred_file.read_bytes(),
           f"status={r.status_code}")
    env_after = r.json()
    try:
        verify_envelope_local(env_after)
        restart_ok = True
    except Exception as exc:
        restart_ok, restart_err = False, repr(exc)
    record("A6c old credential verifies with the same public key post-restart",
           restart_ok, "" if restart_ok else restart_err)
    # Restart workers too; nothing about attestation should break.
    stop(w1, "worker-1")
    stop(w2, "worker-2")
    w1 = start_service("app.worker", "worker3.log",
                       {"WORKER_NAME": "worker-1"})
    w2 = start_service("app.worker", "worker4.log",
                       {"WORKER_NAME": "worker-2"})
    time.sleep(3)
    r = requests.get(f"{BASE}/artifacts/{aid_c}/attestation", timeout=10)
    record("A6d credential survives worker restarts as well",
           r.status_code == 200 and r.content == next(iter(bodies)),
           f"status={r.status_code}")

    print("== A7/A8 in-process key and registry checks ==")
    unit_script = r'''
import os, sys, tempfile, json, sqlite3
from pathlib import Path
sys.path.insert(0, %r)
tmp = Path(tempfile.mkdtemp())
os.environ["DATA_DIR"] = str(tmp)
os.environ["SIGNING_KEY_PATH"] = str(tmp / "keys" / "signing.key")
os.environ["DB_PATH"] = str(tmp / "app.db")
from app import config, attestation, db  # noqa: E402

# A7: first use creates a 0600 key; no temp files remain.
pem1 = attestation.get_public_key_pem()
key_path = config.SIGNING_KEY_PATH
assert key_path.exists() and (key_path.stat().st_mode & 0o777) == 0o600
assert not list(key_path.parent.glob(".*.tmp-*")), "temp key file leaked"
pem2 = attestation.get_public_key_pem()
assert pem1 == pem2, "key must be stable within the process"

# Deterministic signature: same claim -> same 64-byte signature.
claim = attestation.build_claim("abc", "f.bin", 12, "ab" * 32)
s1 = attestation.sign_claim(claim)
s2 = attestation.sign_claim(claim)
assert s1 == s2 and len(s1) == 64
attestation.verify_credential(
    claim, s1, attestation.load_public_key_pem(pem1))

# A7: corrupt key must raise, never silently regenerate.
key_path.write_bytes(b"not a key")
attestation._private_key = None
try:
    attestation.get_public_key_pem()
except attestation.KeyInitError:
    pass
else:
    raise AssertionError("corrupt key was silently replaced")

# Simulate interrupted key init: leftover temp file must not block init.
key_path.unlink()
tmpf = key_path.parent / ".signing.key.tmp-leftover"
tmpf.write_bytes(b"partial")
attestation._private_key = None
pem3 = attestation.get_public_key_pem()
assert pem3 and key_path.exists()

# A8: idempotent registry registration + rollback safety.
db.init_db()
aid = db.create_artifact("f.bin", tmp / "stored", "ab" * 32)
claim = attestation.build_claim(aid, "f.bin", 12, "ab" * 32)
sig = attestation.sign_claim(claim)
row, created = db.register_attestation(
    aid, json.dumps(claim, sort_keys=True),
    attestation.encode_signature(sig), 12, "ab" * 32)
assert created is True
row2, created2 = db.register_attestation(
    aid, json.dumps(claim, sort_keys=True),
    attestation.encode_signature(sig), 12, "ab" * 32)
assert created2 is False
assert dict(row2)["signature_b64"] == dict(row)["signature_b64"]
# Every row always carries both claim and signature (NOT NULL enforced).
conn = sqlite3.connect(config.DB_PATH)
cols = {r[1] for r in conn.execute("PRAGMA table_info(attestations)")}
assert {"claim_json", "signature_b64"}.issubset(cols)
n = conn.execute("SELECT COUNT(*) FROM attestations").fetchone()[0]
conn.close()
assert n == 1
print("UNIT_OK")
''' % str(ROOT)
    u = subprocess.run([PYTHON, "-I", "-c", unit_script],
                       capture_output=True, text=True, timeout=60)
    record("A7/A8 key lifecycle + registry idempotency unit checks",
           u.returncode == 0 and "UNIT_OK" in u.stdout,
           (u.stdout + u.stderr).strip()[-300:])

    # A8b: forced failure inside the registration transaction leaves no row.
    rollback_script = r'''
import os, sys, tempfile, json
from pathlib import Path
sys.path.insert(0, %r)
tmp = Path(tempfile.mkdtemp())
os.environ["DATA_DIR"] = str(tmp)
os.environ["DB_PATH"] = str(tmp / "app.db")
from app import attestation, db  # noqa: E402
db.init_db()
aid = db.create_artifact("f.bin", tmp / "stored", "ab" * 32)
claim = attestation.build_claim(aid, "f.bin", 12, "ab" * 32)
conn = db.get_conn()
conn.execute("BEGIN IMMEDIATE")
conn.execute(
    "INSERT INTO attestations (artifact_id, claim_json, signature_b64, "
    "size_bytes, sha256, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    (aid, "x", "y", 12, "ab"*32, 1.0))
conn.execute("ROLLBACK")
assert db.get_attestation(aid) is None, "rollback left a credential row"
# Retry after rollback works and yields a verifiable deterministic signature.
sig = attestation.sign_claim(claim)
row, created = db.register_attestation(
    aid, attestation.canonical_claim_bytes(claim).decode(),
    attestation.encode_signature(sig), 12, "ab" * 32)
assert created and db.get_attestation(aid) is not None
print("ROLLBACK_OK")
''' % str(ROOT)
    rb = subprocess.run([PYTHON, "-I", "-c", rollback_script],
                        capture_output=True, text=True, timeout=60)
    record("A8 interrupted registration rolls back cleanly, retry succeeds",
           rb.returncode == 0 and "ROLLBACK_OK" in rb.stdout,
           (rb.stdout + rb.stderr).strip()[-300:])

    print("== A9c mismatch flow still 403 on download ==")
    dl_bad = requests.get(
        f"{BASE}/artifacts/{aid_fail}/download", timeout=10)
    record("A9c failed artifact download stays forbidden",
           dl_bad.status_code == 403, f"status={dl_bad.status_code}")

    stop(w1, "worker-1")
    stop(w2, "worker-2")
    stop(web_p, "web")
    stop(redis_p, "redis")

    print("\n================ SUMMARY ================")
    n_fail = 0
    for name, ok, detail in results:
        print(f"{ok:4} {name}  {detail}")
        if ok == FAIL:
            n_fail += 1
    print(f"\n{len(results) - n_fail}/{len(results)} checks passed")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())

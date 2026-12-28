"""Windows x64 release smoke test. Run with py -3.12 scripts/verify_native.py."""
import concurrent.futures
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

if not __debug__ or sys.platform != "win32":
    raise SystemExit("Requires Windows and enabled assertions")
exe = Path(__file__).resolve().parents[1] / "target/release/singularity.exe"
tool = Path(sys.executable).resolve()
# Read the PE version independently of SINGULARITY.
version = subprocess.check_output([
    "powershell.exe", "-NoProfile", "-Command",
    "$v=(Get-Item -LiteralPath $env:TEST_TOOL).VersionInfo; "
    "($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart) -join '.'"
], env=dict(os.environ, TEST_TOOL=str(tool)), text=True).strip()
digest = hashlib.sha256(tool.read_bytes()).hexdigest()
env = {k: os.environ[k] for k in ("SystemRoot", "TEMP", "TMP", "PATH") if k in os.environ}
ctypes.windll.kernel32.AllocConsole()
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]


def cli(*args, token=None, success=True):
    proc = subprocess.run([*base, *args], env=env | ({"SINGULARITY_TOKEN": token} if token else {}),
                          capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
    assert (proc.returncode == 0) == success, (args[0], proc.returncode, proc.stderr.decode())
    return proc.stdout.decode().splitlines()


def call(route, token=None, data=None, expected=200):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        client.request("GET" if data is None else "POST", route, None if data is None else json.dumps(data), headers)
        res = client.getresponse()
        body = json.loads(res.read())
        assert res.status == expected, (route, res.status, body)
        return body
    finally:
        client.close()


def resolve(key, constraint=">=3.12,<4", expected=200):
    return call("/api/v1/resolve", agent, {
        "protocol_version": "1.0", "idempotency_key": key,
        "resource": {"type": "runtime", "name": "python"},
        "constraints": {"version": constraint, "architecture": "x86_64", "capability": "execute"},
        "preferences": [], "reason": "native test"}, expected)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="singularity-native-") as root:
        base = [str(exe), "--root", root, "--port", str(port)]
        marker = Path(root) / "probe.ran"
        probe = Path(root) / "probe.exe"
        source = Path(root) / "probe.rs"
        source.write_text('fn main(){std::fs::write(std::env::current_exe().unwrap().with_extension("ran"), b"ran").unwrap();}')
        subprocess.run(["rustc", str(source), "-o", str(probe)], check=True, cwd=root)
        owner = cli("init")[-1]
        upgrade = sys.argv[1:] == ["--memory-schema"]
        if upgrade:
            helper = Path(root) / "test-migration.exe"
            build = subprocess.check_output(
                ["cargo", "build", "--locked", "--offline", "--release", "--lib", "--message-format=json"],
                cwd=exe.parents[2], text=True)
            native = [arg for line in build.splitlines() for path in json.loads(line).get("linked_paths", [])
                      for arg in ("-L", path)]
            subprocess.run(["rustc", "--edition=2021", "-C", "panic=abort", "-C", "lto=thin", "-O", *native,
                            "-L", f"dependency={exe.parent / 'deps'}", "--extern",
                            f"singularity={exe.parent / 'libsingularity.rlib'}",
                            str(Path(__file__).resolve().with_name("verify_migration.rs")),
                            "-o", str(helper)], check=True, cwd=root)
            subprocess.run([str(helper)], cwd=root, env=env, input=owner.encode(), check=True)
            print("PASS isolated upgrade before native CLI/HTTP verification")
        registration = cli("agent", "register", "--name", "native-test", token=owner)
        aid = registration[0].split()[-1]
        old = registration[-1]
        agent = cli("agent", "rotate-token", "--agent", aid, token=owner)[-1]
        assert old != agent
        grant = ["--agent", aid, "--capability", "resource.resolve", "--scope", "runtime:python"]
        cli("permission", "grant", *grant, token=owner)
        print("PASS bootstrap, registration, rotation, grant")
        for cycle in range(2):
            daemon = subprocess.Popen([*base, "serve"], env=env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
            try:
                for _ in range(100):
                    assert daemon.poll() is None
                    try:
                        assert call("/health") == {"status": "ok"}
                        break
                    except ConnectionRefusedError:
                        time.sleep(.05)
                else:
                    raise RuntimeError("startup timeout")
                cli("agent", "disable", "--agent", aid, token=owner, success=False)
                cli("serve", success=False)
                resources = "/api/v1/resources"
                call(resources, old, expected=401)
                call(resources, expected=401)
                if cycle == 0:
                    inst = "/api/v1/installations"
                    call(inst, owner, {"type": "tool", "name": "probe", "claimed_version": "1.0.0",
                         "path": str(probe), "management_type": "EXTERNAL"}, 201)
                    assert not marker.exists()
                    print("PASS passive registration without running instrumented PE")
                    wrong = call(inst, owner, {"type": "runtime", "name": "python", "claimed_version": "1.0.0",
                                 "path": str(tool), "management_type": "EXTERNAL"}, 201)
                    assert wrong["metadata_version"].startswith(version + ".")
                    call(inst + "/" + wrong["installation_id"] + "/authorize", owner, {})
                    assert resolve("conflict", ">=1", 422)["decision"] == "INTEGRITY_UNVERIFIED"
                    result = call(inst, owner, {"type": "runtime", "name": "python", "claimed_version": version,
                                  "path": str(tool), "management_type": "EXTERNAL"}, 201)
                    assert result["baseline_hash"] == digest
                    url = inst + "/" + result["installation_id"]
                    call(url + "/authorize", agent, {}, 403)
                    call(url + "/authorize", owner, {})
                    online = json.loads("".join(cli("resolve", "--type", "runtime", "--name", "python",
                        "--idempotency-key", "cli-online", "--version", ">=3.12,<4", token=agent)))
                    assert online["decision"] == "RESOLVED" and Path(online["path"]).samefile(tool)
                    print("PASS online CLI and metadata conflict rejection")
                    first = resolve("first")
                    assert first["decision"] == "RESOLVED" and Path(first["path"]).samefile(tool)
                    assert first["claimed_version"] == version and first["architecture"] == "x86_64"
                    assert first["evidence"]["observed_hash"] == digest
                    assert resolve("wrong", ">=4", 422)["decision"] == "NO_COMPATIBLE_VERSION"
                    assert resolve("first")["replayed"]
                    with concurrent.futures.ThreadPoolExecutor(8) as pool:
                        assert all(r["decision"] == "RESOLVED" for r in pool.map(resolve, map(str, range(16))))
                    print("PASS health, mutex, access, Python metadata, hash, constraints, replay, 16 requests")
                else:
                    assert resolve("first")["request_id"] == first["request_id"]
                    assert resolve("restart")["decision"] == "RESOLVED"
                    call(url + "/revoke", owner, {})
                    assert "path" not in resolve("revoked", expected=404)
                    replay = resolve("first")
                    assert replay["replayed"] and str(tool.name) not in json.dumps(replay) and "path" not in replay
                    print("PASS restart, persistence, revoke, replay redaction")
            finally:
                if daemon.poll() is None:
                    daemon.send_signal(signal.CTRL_BREAK_EVENT)
                    assert daemon.wait(timeout=20) == 0
            assert json.loads("\n".join(cli("audit", "verify")))["status"] == "VALID"
        assert not marker.exists()
        subprocess.run([str(probe)], check=True, cwd=root)
        assert marker.read_bytes() == b"ran"
        cli("permission", "revoke", *grant, token=owner)
        db = next(Path(root).rglob("singularity.sqlite3"))
        conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
        assert conn.execute("pragma integrity_check").fetchone() == ("ok",)
        assert not conn.execute("pragma foreign_key_check").fetchall()
        assert conn.execute("pragma journal_mode").fetchone() == ("wal",)
        assert conn.execute("SELECT hex(checksum) FROM schema_migrations WHERE version=1").fetchone()[0].lower() == hashlib.sha256(
            (Path(__file__).resolve().parents[1] / "migrations/0001_initial.sql").read_text(encoding="utf8").encode()
        ).hexdigest()
        assert conn.execute("SELECT count(*) FROM schema_migrations").fetchone() == (2 if upgrade else 1,)
        if upgrade:
            migration = Path(__file__).resolve().parents[1] / "migrations/0002_memory.sql"
            expected = hashlib.sha256(migration.read_text(encoding="utf8").encode()).digest()
            assert conn.execute("SELECT checksum FROM schema_migrations WHERE version=2").fetchone() == (expected,)
            assert conn.execute("SELECT count(*) FROM memory_grants").fetchone() == (0,)
        conn.close()
        for secret in [owner, old, agent]:
            assert secret.encode() not in db.read_bytes()
        print("PASS graceful shutdown, audit, WAL, integrity, FK, token scan")

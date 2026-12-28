"""Opt-in synthetic client trials. Requires explicit approval for NIM and Friday sessions."""
import concurrent.futures as cf
import hashlib
import json
from multiprocessing.connection import Listener
import os
from pathlib import Path
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import verify_native as n

models = {"Aether": "nim-1/super", "Orion": "nim-2/lightning", "Prime": "nim-3/omni"}
route = sys.argv[1]
assert route in ("direct", "opencode", "friday") and __debug__
agents = list(models)
receipts = {}
print("Release SHA256", hashlib.sha256(n.exe.read_bytes()).hexdigest(), flush=True)


def launch(who, script):
    instruction = ("Synthetic Windows integration check. Run exactly this single local command with your shell tool: "
                   "py -3.12 " + script.as_posix() +
                   " . The period is punctuation, not an argument. Do not inspect files, delegate, or change anything. "
                   "Report only the VERIFIED line or a brief failure.")
    if route == "friday":
        messages = [("initialize", dict(protocolVersion="2025-03-26", clientInfo=dict(name="Codex", version="1"),
                                        capabilities={})),
                    ("tools/call", dict(name="ask_teammate", arguments=dict(name=who, text=instruction, wait_seconds=150)))]
        proc = subprocess.Popen(["node", str(Path.home()/".friday/outside-mcp.mjs")],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            for i, (method, params) in enumerate(messages, 1):
                proc.stdin.write(json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params)) + "\n")
                proc.stdin.flush()
                reply = json.loads(proc.stdout.readline())
            return str(reply.get("result", {}))
        finally:
            proc.stdin.close()
    if route == "direct":
        cmd = [sys.executable, str(script)]
    else:
        command = Path(shutil.which("opencode.cmd")).parent/"node_modules/@opencode/cli/bin/opencode.exe"
        cmd = [str(command), "run", "--standalone", "--model", models[who], "--archived", instruction]
    proc = subprocess.run(cmd, cwd=script.parent, capture_output=True, timeout=165,
                          env=dict(os.environ, OPENCODE_DISABLE_MODELS_FETCH="true"))
    return (proc.stdout + proc.stderr).decode(errors="replace")


def trial(who):
    name = who.lower()
    label = secrets.token_hex(12)
    folder = work / label
    folder.mkdir()
    script = folder / (label + ".py")
    shutil.copyfile(Path(__file__).with_name("fo_probe.py"), script)
    event = threading.Event()
    result = []
    def serve():
        with listener.accept() as channel:
            channel.send_bytes(json.dumps(dict(name=name, port=n.port, token=tokens[who],
                other=agents[(agents.index(who)+1)%3].lower(), python=meta["python"], **{name: meta[name]})).encode())
            if not channel.poll(45):
                return
            rid = channel.recv_bytes(100).decode()
            n.call(inst + "/" + ids[name] + "/revoke", owner, {})
            channel.send_bytes(b"revoked")
            if channel.poll(15) and channel.recv_bytes(20) == b"verified":
                result.append(rid)
        event.set()
    listener = Listener(r"\\.\pipe\singularity-" + label, family="AF_PIPE")
    threading.Thread(target=serve, daemon=True).start()
    try:
        response = launch(who, script)
        event.wait(1)
        flags = [k for k in ("permission", "denied", "rate limit", "429", "403", "timeout", "not found",
                 "not allowed", "error", "unavailable", "failed", "verified", "401", "busy") if k in response.lower()]
        print(route, who, "pipe", bool(result), "receipt", bool(result and result[0] in response), flags, flush=True)
        if result and result[0] in response:
            receipts[who] = result[0]
            return True
        return False
    except Exception as e:
        print(who, type(e).__name__, flush=True)
        return False


with tempfile.TemporaryDirectory(prefix="fo-") as root, tempfile.TemporaryDirectory(prefix="fo-client-",dir=Path(__file__).resolve().parents[3]) as tmp:
    work = Path(tmp)
    n.base = [str(n.exe), "--root", root, "--port", str(n.port)]
    owner = n.cli("init")[-1]
    tokens, actors, ids, meta = {}, {}, {}, {}
    src = Path(root)/"fixture.rs"
    src.write_text('fn main(){println!("PROBE_OK");}')
    fixture = Path(root)/"fixture.exe"
    subprocess.run(["rustc", str(src), "-o", str(fixture)], cwd=root, check=True)
    for who in agents:
        reg = n.cli("agent", "register", "--name", who, token=owner)
        actors[who], tokens[who] = reg[0].split()[-1], reg[-1]
        for scope in ["runtime:python", "tool:"+who.lower()]:
            n.cli("permission", "grant", "--agent", actors[who], "--capability", "resource.resolve", "--scope", scope, token=owner)
    assert len(set(tokens.values())) == len(set(actors.values())) == 3
    daemon = subprocess.Popen([*n.base, "serve"], env=n.env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    try:
        for _ in range(80):
            try:
                if n.call("/health")["status"] == "ok":
                    break
            except ConnectionRefusedError:
                time.sleep(.1)
        inst = "/api/v1/installations"
        for name in ["python"] + [x.lower() for x in agents]:
            path = n.tool if name == "python" else Path(root)/(name+".exe")
            if name != "python":
                shutil.copyfile(fixture, path)
            data = n.call(inst, owner, dict(type="runtime" if name=="python" else "tool", name=name,
                claimed_version=n.version if name=="python" else "1.0.0", path=str(path), management_type="EXTERNAL"), 201)
            ids[name] = data["installation_id"]
            meta[name] = dict(path=str(path), hash=hashlib.sha256(path.read_bytes()).hexdigest())
            assert data["baseline_hash"] == meta[name]["hash"]
            assert n.call(inst+"/"+ids[name]+"/authorize", owner, {})["authorization_status"] == "AUTHORIZED"
        print("PASS identities, grants, register and authorize", flush=True)
        with cf.ThreadPoolExecutor(3) as pool:
            replies = list(pool.map(trial, agents))
    finally:
        if daemon.poll() is None:
            daemon.send_signal(signal.CTRL_BREAK_EVENT)
            assert daemon.wait(timeout=20) == 0
    assert json.loads("".join(n.cli("audit","verify")))["status"] == "VALID"
    db = sqlite3.connect(next(Path(root).rglob("singularity.sqlite3")).as_uri()+"?mode=ro",uri=True)
    for who, aid in actors.items():
        decisions = dict(db.execute("SELECT json_extract(payload,'$.idempotency_key'),json_extract(payload,'$.decision') FROM audit_log WHERE actor_id=? AND action='resolution.decided'",(aid,)))
        print(who, decisions, flush=True)
        stored = db.execute("SELECT id FROM requests WHERE agent_id=? AND idempotency_key=?", (aid,who.lower())).fetchone()
        assert stored and stored[0] == receipts.get(who)
        assert db.execute("SELECT count(*) FROM audit_log WHERE actor_id=? AND action='resolution.decided' AND json_extract(payload,'$.request_id')=?", (aid,stored[0])).fetchone()[0] == 1
        print(route,who,"matched request",stored[0],"actor",aid,flush=True)
        assert decisions == {"deny":"DENIED","python":"RESOLVED",who.lower():"RESOLVED","fresh":"RESOURCE_UNAVAILABLE"}
        assert db.execute("SELECT count(*) FROM audit_log WHERE actor_id=? AND action='resolution.replay_denied'",(aid,)).fetchone()[0] == 1
    db.close()
    assert all(replies)
    print("PASS",route,"all clients, isolation, verified execution, revocation, replay and audit")

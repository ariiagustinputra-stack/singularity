"""One-shot Windows client probe. Only receives a disposable agent token over a local pipe."""
import hashlib
import http.client
import json
import os
from multiprocessing.connection import Client
from pathlib import Path
import subprocess
import sys

if not __debug__:
    raise SystemExit(2)
pipe = Client(r"\\.\pipe\singularity-" + Path(__file__).stem, family="AF_PIPE")
cfg = json.loads(pipe.recv_bytes())
name = cfg["name"]


def request(route, payload=None, status=200):
    c = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=15)
    try:
        c.request("GET" if payload is None else "POST", "/api/v1/" + route,
                  None if payload is None else json.dumps(payload),
                  {"Content-Type": "application/json", "Authorization": "Bearer " + cfg["token"]})
        r = c.getresponse()
        obj = json.loads(r.read())
        assert r.status == status, (route, r.status, obj.get("decision"))
        return obj
    finally:
        c.close()


def resolve(resource, key, status=200):
    return request("resolve", {
        "protocol_version": "1.0", "idempotency_key": key,
        "resource": {"type": "runtime" if resource == "python" else "tool", "name": resource},
        "constraints": {"capability": "execute", "architecture": "x86_64"},
        "preferences": [], "reason": "local integration"
    }, status)


visible = {r["name"] for r in request("resources")["resources"]}
assert visible == {"python", name}
assert resolve(cfg["other"], "deny", 403)["decision"] == "DENIED"
request("audit", status=403)
for resource in ("python", name):
    result = resolve(resource, resource)
    assert result["decision"] == "RESOLVED" and not result["replayed"]
    path = Path(result["path"])
    assert path.samefile(cfg[resource]["path"])
    assert hashlib.sha256(path.read_bytes()).hexdigest() == cfg[resource]["hash"] == result["evidence"]["observed_hash"]
    command = [str(path), "-I", "-S", "-V"] if resource == "python" else [str(path)]
    output = subprocess.check_output(command, env={"SystemRoot": os.environ["SystemRoot"]}, timeout=10)
    assert output.startswith(b"Python 3.12.") if resource == "python" else output.strip() == b"PROBE_OK"
pipe.send_bytes(result["request_id"].encode())
assert pipe.recv_bytes() == b"revoked"
fresh = resolve(name, "fresh", 404)
assert fresh["decision"] == "RESOURCE_UNAVAILABLE" and "path" not in fresh
replay = resolve(name, name)
assert replay["replayed"] and replay["current_eligibility"] == "DENIED" and "path" not in replay
assert replay["request_id"] == result["request_id"] and replay["reason"] == "AUTHORIZATION_REVOKED"
pipe.send_bytes(b"verified")
print("VERIFIED", result["request_id"])

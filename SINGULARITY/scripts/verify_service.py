"""Local Slice 2C discovery gate. Exit 2 means missing official test identities."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGET = "memory_service"
MANIFEST = "ac2c57f4cb1547980cfbde3336dab99bd1a8861ba6402145b46eac9ecb5c184e"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def official():
    doc = (ROOT / "SLICE-2C-DECISIONS.md").read_text(encoding="utf-8")
    require(sha256(doc.encode()).hexdigest() == MANIFEST, "unreviewed manifest")
    names = re.findall(r"^\| C-0[1-7] \| memory_service \| \x60([^\x60]+)\x60 \|$", doc, re.M)
    require(len(names) == len(set(names)) == 30, "invalid manifest")
    return set(names)


def cargo(*args):
    proc = subprocess.run(["cargo", *args], cwd=ROOT, capture_output=True,
                          text=True, encoding="utf-8", errors="strict")
    if proc.returncode:
        raise ValueError(f"cargo {args[0]} exit {proc.returncode}")
    return proc.stdout


def target(metadata):
    matches = [t for p in metadata["packages"] if p["name"] == "singularity"
               for t in p["targets"] if t["name"] == TARGET and t["kind"] == ["test"]]
    require(len(matches) == 1 and matches[0]["test"] and
            Path(matches[0]["src_path"]).resolve() ==
            ROOT / "tests/integration/memory_service.rs", "missing or ambiguous target")


def parse(log, listing):
    lines = [line for line in log.splitlines() if line]
    require(len(lines) >= 2, "empty or truncated log")
    summary = lines.pop()
    if not listing:
        heading = lines.pop(0)
        require(heading == f"running {len(lines)} tests", "invalid run count")
    pattern = r"([\w:]+): test" if listing else r"test ([\w:]+) \.\.\. ok"
    names = set()
    for line in lines:
        row = re.fullmatch(pattern, line)
        require(row and row[1] not in names, "duplicate, ambiguous or nonpassing test")
        names.add(row[1])
    require(names, "no tests")
    expected = (f"{len(names)} tests, 0 benchmarks" if listing else
                rf"test result: ok\. {len(names)} passed; 0 failed; 0 ignored; "
                r"0 measured; 0 filtered out; finished in [0-9.]+s")
    require(re.fullmatch(expected, summary), "invalid summary")
    return names


def verify():
    expected = official()
    target(json.loads(cargo("metadata", "--format-version=1", "--no-deps",
                            "--locked", "--offline", "--all-features")))
    args = ("test", "--locked", "--offline", "--all-features", "--test", TARGET, "--")
    found = parse(cargo(*args, "--list", "--color", "never"), True)
    passed = parse(cargo(*args, "--test-threads=4", "--color", "never"), False)
    require(found == passed, "discovery differs from execution")
    missing = sorted(expected - passed)
    print(json.dumps(dict(manifest=MANIFEST, discovered=len(found), passed=sorted(passed),
                          missing=missing, extra=sorted(found - expected)), indent=2))
    return 2 if missing else 0


if __name__ == "__main__":
    try:
        sys.exit(verify())
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL: {exc}")

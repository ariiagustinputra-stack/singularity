"""Run from the Rust crate with Python 3.12. Write evidence outside the source tree."""
import re
import subprocess
import sys
from pathlib import Path

output = Path(sys.argv[1]).resolve()
commands = [
    "rustc -Vv", "cargo fmt --all -- --check",
    "cargo clippy --locked --all-targets --all-features -- -D warnings",
    "cargo test --locked --all-targets --all-features -- --list",
    "cargo test --locked --all-targets --all-features",
    "cargo build --release --locked",
    "python scripts/verify_sqlite.py", "python scripts/verify_workflow_order.py",
    "python scripts/verify_native.py"
]
with output.open("x", encoding="utf8") as log:
    for command in commands:
        print(command, flush=True)
        args = command.split()
        if args[0] == "python":
            args[0] = sys.executable
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
        text = result.stdout.decode("utf8", errors="replace")
        print(command, text, sep="\n", file=log, flush=True)
        result.check_returncode()
        if command.endswith("--list"):
            discovered = sorted(re.findall(r"^(\S+): test\r?$", text, re.M))
        elif command.startswith("cargo test"):
            passed = sorted(re.findall(r"^test (\S+) \.\.\. ok\r?$", text, re.M))
            if not discovered or passed != discovered or re.search(r"\b[1-9]\d* ignored", text):
                raise RuntimeError("test discovery mismatch or ignored tests")
            print(f"Discovery parity {len(passed)}/{len(discovered)}", file=log)
        print("PASS", file=log, flush=True)

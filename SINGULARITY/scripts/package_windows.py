"""Package a clean, tested local commit. Run in the crate after verify_release.py."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import zipfile


def git(*args):
    return subprocess.check_output(["git", "-C", "..", "-c", "core.autocrlf=false", *args])


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(name, files):
    path = out / name
    with zipfile.ZipFile(path, "x") as z:
        for member, data in sorted(files.items()):
            info = zipfile.ZipInfo(member, (1980, 1, 1, 0, 0, 0))
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(path) as z:
        assert set(z.namelist()) == set(files)
        assert all(z.read(k) == v for k, v in files.items())


if not __debug__ or subprocess.check_output(["git", "status", "--porcelain"]).strip():
    raise SystemExit("Requires enabled assertions and clean checkout")
head = git("rev-parse", "HEAD").decode().strip()
log = Path(sys.argv[1]).read_bytes()
assert b"Discovery parity" in log and b"PASS graceful shutdown" in log and log.strip().endswith(b"PASS")
exe = Path("target/release/singularity.exe").read_bytes()
offset = struct.unpack_from("<I", exe, 60)[0]
assert exe[:2] == b"MZ" and exe[offset:offset+6] == b"PE\x00\x00\x64\x86"
offline = Path(sys.argv[3]).read_bytes()
assert b"WSAEACCES 10013" in offline and b"PASS offline release CLI" in offline
assert b"test gateway::offline_handler_lifecycle ... ok" in offline
clients = []
for mode, path in zip(("opencode", "friday"), sys.argv[4:6], strict=True):
    item = Path(path).read_bytes()
    assert digest(exe).encode() in item and ("PASS "+mode+" all clients").encode() in item
    for agent in ("Aether", "Orion", "Prime"):
        assert (mode+" "+agent+" matched request ").encode() in item
    clients.append(item)
out = Path(sys.argv[2])
out.mkdir()
with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", head + ":SINGULARITY"))) as tar:
    source = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}
assert source["Cargo.lock"] == git("show", head + ":SINGULARITY/Cargo.lock")
assert source["Cargo.lock"] == Path("Cargo.lock").read_bytes().replace(b"\r\n", b"\n")
archive("SINGULARITY-Source.zip", source)
files = {name: source[name] for name in ("Cargo.lock", "README.md", "INSTALL.md", "LICENSE",
    "ACCEPTANCE-TESTS.md", "SECURITY.md", "BUILD-WINDOWS.md", "TEST-REPORT.md", "CLEANUP.md", "FRIDAY-OPENCODE.md")}
files["CLIENT-OUTPUT.txt"] = b"\n".join(clients)
files["OFFLINE-OUTPUT.txt"] = offline
files["singularity.exe"] = exe
files["TEST-REPORT.txt"] = source["TEST-REPORT.md"]
files["TEST-OUTPUT.txt"] = log
files["BUILD-REPORT.txt"] = (
    f"SINGULARITY Slice 1 / verifikasi lokal Windows x64\nGit {head}\n"
    f"SHA256 executable {digest(exe)}\nSHA256 Cargo.lock {digest(source['Cargo.lock'])}\n"
    "Target x86_64-pc-windows-msvc. Lihat TEST-OUTPUT.txt untuk versi dan hasil.\n"
    "Sumber ZIP berisi subtree SINGULARITY dari commit lokal, tanpa frontend lama.\n"
    "Dari crate pada checkout bersih dengan Python 3.12, Rust sesuai pin, MSVC dan SDK\n"
    "py -3.12 scripts/verify_release.py ../output.log\n"
    "py -3.12 scripts/package_windows.py ../output.log ../../paket-baru ../../offline.log ../../opencode.log ../../friday.log\n"
    "Direktori tujuan harus baru. Waktu ZIP tetap. Log, jalur dan toolchain dapat mengubah byte antar-build.\n"
).encode()
for name, data in files.items():
    (out / name).write_bytes(data)
archive("SINGULARITY-Windows-x64.zip", files)
manifest = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(out.iterdir()))
(out / "SHA256SUMS.txt").write_text(manifest, encoding="ascii", newline="\n")
print(head, len(source), len(files))

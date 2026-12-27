# KILO-INTEGRATION — Real Windows 11 Verification Guide

Kilo Code integration (`KILO-001` through `KILO-010`) cannot run in the Linux sandbox. Synthetic API tests do **not** satisfy `KILO-*`.

## Steps (Windows 11 x64)

1. Build `singularity.exe` using `BUILD-WINDOWS.md`.
2. Initialize SINGULARITY:
   ```powershell
   .\singularity.exe --root D:\SINGULARITY init
   ```
   Save the one-time `OWNER_TOKEN`.
3. While daemon is stopped, register Kilo agent and grant permission:
   ```powershell
   $env:SINGULARITY_TOKEN = "<OWNER_TOKEN>"
   .\singularity.exe --root D:\SINGULARITY agent register --name kilo
   .\singularity.exe --root D:\SINGULARITY permission grant --agent kilo --capability resource.resolve --scope runtime:python --effect ALLOW
   ```
   Save the one-time `KILO_TOKEN`.
4. Start daemon:
   ```powershell
   .\singularity.exe --root D:\SINGULARITY --port 47891 serve
   ```
5. Register and authorize an already-installed Python executable (separate terminal):
   ```powershell
   $env:SINGULARITY_TOKEN = "<OWNER_TOKEN>"
   .\singularity.exe --root D:\SINGULARITY --port 47891 resource register --type runtime --name python --claimed-version 3.12.10 --path "C:\Path\To\python.exe" --management-type EXTERNAL
   .\singularity.exe --root D:\SINGULARITY --port 47891 resource authorize --installation-id "<INSTALLATION_ID>"
   ```
6. From real Kilo Code using `KILO_TOKEN`, call `POST http://127.0.0.1:47891/api/v1/resolve` (or run `singularity resolve`).
7. Confirm Kilo receives `decision: "RESOLVED"`, real `path`, `checked_at`, and `ENTRYPOINT_ONLY` hashes, and executes `<returned_path> --version`.
8. Verify audit trail with `singularity --root D:\SINGULARITY audit verify`.
9. Revoke the installation, confirm a new Kilo request fails (`RESOURCE_UNAVAILABLE`), and confirm replaying the original `idempotency_key` returns `current_eligibility: "DENIED"` with **no `path` field**.

Helper script: `scripts/run-kilo-demo.ps1`.

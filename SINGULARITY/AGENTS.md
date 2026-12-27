# AGENTS — Operating Contract for AI Agents and Engineering Roles

## Core Authority Separation

- **Owner**: Defines security boundaries, registers executables, grants/revokes authorizations, manages agent credentials and permissions.
- **SINGULARITY**: Applies compiled-in deterministic policy and records auditable decisions.
- **Agents (e.g., Kilo Code)**: Declare resource requirements via `/api/v1/resolve` or `singularity resolve`. Agents never manage infrastructure, mutate registry state, or bypass authorization.
- **AI Models**: Never participate in runtime resolution or security decisions.

## Engineering Rules for Contributors

1. Do not expand Slice 1 scope or introduce reserved/empty database tables.
2. Never replace Rust backend code with JavaScript/TypeScript or mock backends.
3. Never fabricate `Cargo.lock`, `singularity.exe`, checksums, or passing test statuses.
4. Keep `SINGULARITY_TOKEN` out of CLI arguments, logs, audit payloads, and committed files.
5. Preserve all 101 acceptance criteria in `ACCEPTANCE-TESTS.md`.
6. Never use `0.0.0.0` binding, wildcard CORS, or unverified branch-moving GitHub Actions.

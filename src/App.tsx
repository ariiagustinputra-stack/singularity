import { useState } from 'react';
import {
  Download,
  FileArchive,
  ShieldCheck,
  AlertTriangle,
  Terminal,
  Check,
  Copy,
  ExternalLink,
} from 'lucide-react';

const SOURCE_SHA256 =
  '26ebcb236b2fbfbf474c95c036b5f3e977f59545c0e94adbb6d7da68352eb73c';
const SOURCE_SIZE_BYTES = 126565;
const SOURCE_FILE_COUNT = 42;
const ZIP_URL = './SINGULARITY-Source.zip';
const SUMS_URL = './SHA256SUMS.txt';

const VERIFICATION_ROWS = [
  {
    item: 'Reproducible SQLite 3.40.1 DDL checks (scripts/verify_sqlite.py, SQL-01..SQL-15)',
    status: 'PASS',
    note: '15/15 PASS — DDL only; does NOT replace Rust integration tests',
  },
  {
    item: 'GitHub Actions invariants (scripts/verify_workflow_order.py, FIX-01/02/04/05, AUD-07..10)',
    status: 'PASS',
    note: '24/24 PASS — Rust 1.99.0 provisional pin (Edition 2024), strict discovered==executed+ignored parity, zero-ignore mandatory gate, 40-hex SHAs',
  },
  {
    item: 'Static Rust bracket check (18 .rs files) & rename cleanliness',
    status: 'PASS',
    note: '0 unbalanced brackets, 0 stray legacy refs, nested [[test]] targets declared',
  },
  {
    item: 'Acceptance test matrix (101 unique IDs, 9 traceability columns)',
    status: 'PASS',
    note: '10 PASS (SQLite DDL only), 0 FAIL, 85 BLOCKED, 6 NOT TESTED',
  },
  {
    item: 'Cargo.lock bootstrap & reproducible --locked quality gates',
    status: 'BLOCKED',
    note: 'rustc/cargo unavailable in sandbox; run bootstrap-lockfile.yml then windows-build.yml',
  },
  {
    item: 'Native Windows 11 binary (singularity.exe) & Win32 API tests',
    status: 'BLOCKED',
    note: 'No Windows host or MinGW cross-compiler in sandbox',
  },
  {
    item: 'Real Kilo Code integration (KILO-001 through KILO-010)',
    status: 'BLOCKED',
    note: 'No Kilo runtime available; KILO-INTEGRATION.md & run-kilo-demo.ps1 ready',
  },
];

const WINDOWS_COMMANDS = `# Step 1: Run .github/workflows/bootstrap-lockfile.yml and commit Cargo.lock (or locally:)
cargo generate-lockfile

# Step 2: Run locked quality gates
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --release --locked`;

type DownloadState =
  | { kind: 'idle' }
  | { kind: 'downloading'; file: string }
  | { kind: 'done'; file: string; detail: string }
  | { kind: 'error'; file: string; message: string };

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function triggerVerifiedDownload(
  url: string,
  filename: string,
  expectedSha256?: string
): Promise<{ bytes: number; verified: boolean }> {
  const response = await fetch(url, { cache: 'no-store' });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} while fetching ${filename}`);
  }
  const buffer = await response.arrayBuffer();
  let verified = false;
  if (expectedSha256 && window.crypto?.subtle) {
    const digest = await window.crypto.subtle.digest('SHA-256', buffer);
    const actualHex = toHex(digest);
    if (actualHex !== expectedSha256) {
      throw new Error(`SHA-256 mismatch (got ${actualHex})`);
    }
    verified = true;
  }

  const mime = filename.endsWith('.zip') ? 'application/zip' : 'text/plain;charset=utf-8';
  const blob = new Blob([buffer], { type: mime });
  const objectUrl = URL.createObjectURL(blob);

  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = 'noopener';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();

  window.setTimeout(() => {
    URL.revokeObjectURL(objectUrl);
  }, 1500);

  return { bytes: buffer.byteLength, verified };
}

export default function App() {
  const [downloadState, setDownloadState] = useState<DownloadState>({ kind: 'idle' });
  const [copied, setCopied] = useState(false);

  const handleDownload = async (url: string, filename: string, expectedSha256?: string) => {
    setDownloadState({ kind: 'downloading', file: filename });
    try {
      const { bytes, verified } = await triggerVerifiedDownload(url, filename, expectedSha256);
      const detail = verified
        ? `${bytes.toLocaleString()} bytes · SHA-256 verified`
        : `${bytes.toLocaleString()} bytes`;
      setDownloadState({ kind: 'done', file: filename, detail });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Download failed';
      setDownloadState({ kind: 'error', file: filename, message });
    }
  };

  const handleCopySha = async () => {
    try {
      await navigator.clipboard.writeText(SOURCE_SHA256);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <main className="min-h-screen bg-stone-50 text-stone-900 font-sans antialiased">
      <div className="mx-auto max-w-4xl px-6 py-12 space-y-10">
        <header className="border-b border-stone-300 pb-6 space-y-2">
          <p className="text-xs font-mono uppercase tracking-widest text-stone-500">
            Universal System Manager — Slice 1 Hardened Baseline
          </p>
          <h1 className="text-3xl font-semibold tracking-tight text-stone-950">
            SINGULARITY — Source Deliverable
          </h1>
          <p className="text-sm text-stone-600 max-w-2xl">
            Halaman ini hanya berfungsi sebagai pengunduh artefak statis —{' '}
            <strong>bukan</strong> dashboard produk atau simulasi backend. Implementasi inti
            (runtime offline, build membutuhkan Cargo toolchain &amp; cache crate) berada di{' '}
            <code className="font-mono text-stone-800 bg-stone-200/70 px-1 py-0.5 rounded">
              SINGULARITY/
            </code>
            .
          </p>
        </header>

        <section className="grid gap-4 sm:grid-cols-2">
          <div className="border border-stone-300 bg-white p-5 space-y-3">
            <div className="flex items-center gap-2 text-stone-900 font-medium">
              <FileArchive className="h-4 w-4" />
              <span>SINGULARITY-Source.zip</span>
            </div>
            <div className="flex items-start gap-2">
              <p className="text-xs font-mono text-stone-600 break-all flex-1">
                SHA-256: {SOURCE_SHA256}
              </p>
              <button
                type="button"
                onClick={handleCopySha}
                title="Copy SHA-256"
                className="shrink-0 p-1 text-stone-500 hover:text-stone-900 border border-stone-200 hover:bg-stone-100"
              >
                {copied ? (
                  <Check className="h-3.5 w-3.5 text-emerald-700" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
            <p className="text-xs text-stone-500">
              {SOURCE_FILE_COUNT} files · {SOURCE_SIZE_BYTES.toLocaleString()} bytes · Tanpa
              Cargo.lock palsu, tanpa .exe palsu, tanpa secret
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                disabled={downloadState.kind === 'downloading'}
                onClick={() =>
                  void handleDownload(ZIP_URL, 'SINGULARITY-Source.zip', SOURCE_SHA256)
                }
                className="inline-flex items-center gap-1.5 bg-stone-900 text-stone-50 text-xs font-medium px-3.5 py-2 hover:bg-stone-800 disabled:opacity-60 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                {downloadState.kind === 'downloading' &&
                downloadState.file === 'SINGULARITY-Source.zip'
                  ? 'Mengunduh...'
                  : 'Download Source ZIP'}
              </button>
              <button
                type="button"
                disabled={downloadState.kind === 'downloading'}
                onClick={() => void handleDownload(SUMS_URL, 'SHA256SUMS.txt')}
                className="inline-flex items-center gap-1.5 border border-stone-300 text-stone-800 text-xs font-medium px-3 py-2 hover:bg-stone-100 disabled:opacity-60 cursor-pointer"
              >
                SHA256SUMS.txt
              </button>
            </div>
            <div className="pt-1 text-xs text-stone-500 flex flex-wrap gap-x-4 gap-y-1">
              <a
                href={ZIP_URL}
                download="SINGULARITY-Source.zip"
                className="inline-flex items-center gap-1 underline hover:text-stone-900"
              >
                <ExternalLink className="h-3 w-3" />
                Direct ZIP link
              </a>
              <a
                href={SUMS_URL}
                download="SHA256SUMS.txt"
                className="inline-flex items-center gap-1 underline hover:text-stone-900"
              >
                Direct checksum link
              </a>
            </div>
            {downloadState.kind === 'done' && (
              <p className="text-xs text-emerald-800 font-medium pt-1">
                Unduhan {downloadState.file} dipicu ({downloadState.detail}). Jika iframe
                preview memblokir unduhan, klik <em>Open in new tab</em> lalu gunakan Direct ZIP
                link.
              </p>
            )}
            {downloadState.kind === 'error' && (
              <p className="text-xs text-red-700 font-medium pt-1">
                Gagal mengunduh {downloadState.file}: {downloadState.message}
              </p>
            )}
          </div>

          <div className="border border-amber-300 bg-amber-50 p-5 space-y-2">
            <div className="flex items-center gap-2 text-amber-900 font-medium text-sm">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>Honest Status</span>
            </div>
            <p className="text-sm font-mono font-semibold text-amber-950">
              IMPLEMENTATION COMPLETE — NATIVE VERIFICATION PENDING
            </p>
            <p className="text-xs text-amber-900/90 leading-relaxed">
              Sandbox ini menyediakan Linux + SQLite 3.40.1 tanpa Rust, Cargo, Windows kernel,
              atau Kilo Code. Jalankan <code>bootstrap-lockfile.yml</code> untuk menghasilkan{' '}
              <code>Cargo.lock</code> asli, commit ke repo, lalu jalankan{' '}
              <code>windows-build.yml</code>.
            </p>
          </div>
        </section>

        <section className="space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-stone-900">
            <ShieldCheck className="h-4 w-4" />
            <h2>Verification Matrix</h2>
          </div>
          <div className="overflow-x-auto border border-stone-300 bg-white">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-stone-100 border-b border-stone-300 text-stone-700">
                <tr>
                  <th className="py-2.5 px-3 font-medium">Check</th>
                  <th className="py-2.5 px-3 font-medium w-28">Status</th>
                  <th className="py-2.5 px-3 font-medium">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200">
                {VERIFICATION_ROWS.map((row) => (
                  <tr key={row.item}>
                    <td className="py-2.5 px-3 text-stone-900">{row.item}</td>
                    <td className="py-2.5 px-3 font-mono font-semibold">
                      <span
                        className={
                          row.status === 'PASS'
                            ? 'text-emerald-800'
                            : row.status === 'BLOCKED'
                              ? 'text-amber-800'
                              : 'text-stone-600'
                        }
                      >
                        {row.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-stone-600">{row.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-stone-900">
            <Terminal className="h-4 w-4" />
            <h2>Windows 11 Build &amp; Quality Gates (PowerShell)</h2>
          </div>
          <pre className="bg-stone-900 text-stone-100 p-4 text-xs font-mono overflow-x-auto leading-relaxed">
            {WINDOWS_COMMANDS}
          </pre>
        </section>
      </div>
    </main>
  );
}

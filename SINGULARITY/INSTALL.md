# Instalasi dan operasi Windows x64

1. Periksa SHA256SUMS.txt terhadap paket dengan Get-FileHash -Algorithm SHA256. Dapatkan pembanding dari sumber tepercaya. Ekstrak ZIP ke folder privat. Gunakan terminal biasa tanpa perekaman.
2. Pilih direktori data baru di volume NTFS lokal milik pengguna. Contoh PowerShell di bawah memakai satu direktori untuk semua perintah. Default tanpa override adalah D:\SINGULARITY dan port 47891. Opsi --root mengalahkan SINGULARITY_ROOT. Gunakan --port yang sama di klien dan daemon.
3. Simpan token yang ditampilkan sekali ke penyimpanan rahasia pribadi. Jangan masukkan token ke argumen, riwayat shell, tangkapan layar, atau file proyek.

~~~powershell
$root = Join-Path $env:LOCALAPPDATA 'Singularity'
.\singularity.exe --root $root init
$env:SINGULARITY_TOKEN = [Net.NetworkCredential]::new('',(Read-Host 'Owner' -AsSecureString)).Password
try {
  .\singularity.exe --root $root agent register --name local-agent
  .\singularity.exe --root $root permission grant --agent local-agent --capability resource.resolve --scope runtime:python
} finally { Remove-Item Env:SINGULARITY_TOKEN }
.\singularity.exe --root $root serve
~~~

Dari terminal kedua di folder program, gunakan port yang sama. Contoh berikut mengasumsikan Python 3.12 x64 terpasang. Versi file PE Windows bisa berbeda dari versi paket. Periksa hasil registrasi sebelum menyetujui ID.

~~~powershell
Invoke-RestMethod http://127.0.0.1:47891/health
$tool = py -3.12 -c "import sys;print(sys.executable)"
$v = (Get-Item -LiteralPath $tool).VersionInfo
$version = ($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart) -join '.'
$env:SINGULARITY_TOKEN = [Net.NetworkCredential]::new('',(Read-Host 'Owner' -AsSecureString)).Password
try {
  .\singularity.exe resource register --type runtime --name python --claimed-version $version --path $tool --management-type EXTERNAL
  .\singularity.exe resource authorize --installation-id (Read-Host 'ID terverifikasi')
} finally { Remove-Item Env:SINGULARITY_TOKEN }
$env:SINGULARITY_TOKEN = [Net.NetworkCredential]::new('',(Read-Host 'Agent' -AsSecureString)).Password
try {
  .\singularity.exe resolve --type runtime --name python --version '>=3.12,<4' --idempotency-key ([guid]::NewGuid().ToString())
} finally { Remove-Item Env:SINGULARITY_TOKEN }
~~~

Hentikan daemon dengan Ctrl+C. Jalankan .\singularity.exe --root $root audit verify di terminal pertama. Untuk rotasi token dan perubahan izin, hentikan daemon dahulu. Gunakan agent rotate-token --agent local-agent dengan kredensial Owner.

## Pemecahan masalah

- HTTP 401 berarti periksa token aktif dan rotasi terakhir. HTTP 403 berarti periksa Host loopback, peran, scope dan DENY.
- HTTP 404 atau 422 berarti periksa status CURRENT dan AUTHORIZED, versi PE, arsitektur, hash dan jalur. Hindari junction, reparse point, hard link dan direktori case-sensitive. Perubahan binary perlu registrasi ulang dan otorisasi baru.
- HTTP 503 berarti periksa kesiapan, kapasitas dan timeout. Gunakan key dan payload identik untuk melihat keputusan resolve sebelumnya. Cek status operasi administratif sebelum mengulang.
- Jika mutex terkunci, periksa status dan hentikan instance lama secara normal. Untuk kegagalan integritas, simpan salinan database beserta WAL dan SHM setelah proses berhenti. Jangan reset, hapus atau timpa data.
- Jika Windows melaporkan DLL MSVC hilang, periksa ketersediaan Visual C++ Redistributable x64 dengan pemilik mesin. Paket belum diuji pada mesin bersih.

# Usulan cleanup untuk Axell

Tidak ada aset lama yang dihapus atau dipublikasikan. Sumber build aktif berada di SINGULARITY/ dan workflow GitHub di .github/workflows pada root.

1. Simpan dokumen visi __AXELL_BRAIN_41b3e3bc.txt serta dokumen teknis. Tinjau prompt Paste_December dan gambar public/assets/aistudio secara privat. Folder public dapat mengekspos konten internal jika frontend diterbitkan.
2. Arsip ZIP root dan public sama dengan SHA-256 26ebcb236b2fbfbf474c95c036b5f3e977f59545c0e94adbb6d7da68352eb73c. Keduanya mendahului perubahan lokal. Jangan distribusikan. Setelah persetujuan, pensiunkan dua ZIP, SHA256SUMS statis dan konstanta hash React. Buat paket dari commit terverifikasi.
3. Setelah konfirmasi tidak ada konsumen, arsipkan halaman unduhan React, TypeScript, Vite, index.html, metadata.json, aset dan package.json termasuk Google GenAI. Backend Rust tidak memerlukannya. Halaman unduh dan npm dev akan berhenti tersedia. Script dev lama memakai bind semua antarmuka, jangan jalankan.
4. Workflow nested adalah referensi untuk crate mandiri. Bandingkan dengan workflow root sebelum konsolidasi. Pertahankan bootstrap dan format patch sebagai riwayat sampai pengganti disetujui. Jangan aktifkan CI, unggah atau push tanpa izin.

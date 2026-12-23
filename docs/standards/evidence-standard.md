# Standar evidence BrebesKab-CSIRT-Tools

Bundel yang dihasilkan oleh `scripts/evidence.py` menggunakan skema
`brebeskab-csirt-final-report-source/v1`. Dokumen modul, catatan manual, dan
timeline merupakan sumber bukti. Bundel menyimpan path relatif dan SHA-256
setiap file yang dikoleksi.

## Catatan hasil checklist

Gunakan satu ID checklist untuk setiap catatan hasil terstruktur. Catatan
manual baru menggunakan YAML dengan `schema_version`, `project_id`,
`checklist_id`, `status`, waktu observasi, ringkasan observasi, dan referensi
bukti yang sudah disanitasi. Isi `activity_id` bila ID aktivitas yang
menghasilkan bukti tersebut diketahui. Jangan mengisi ID berdasarkan dugaan.

Status `partial` menunjukkan ada hasil tetapi bukti belum lengkap.
Persetujuan RoE membuktikan otorisasi kegiatan. Status pemeriksaan diambil
dari artefak hasil modul. Dokumen lama tetap dapat dikoleksi melalui
pemetaan artefak bawaan yang dikenali.

## Jejak aktivitas

Timeline mencatat waktu, Activity ID, fase, item, tindakan, status, dan
operator. Jika pemanggil tidak mengisi operator, modul activity menggunakan
nama akun sistem saat pencatatan. Identitas yang belum diketahui pada
catatan lama tetap ditandai dalam bundel.

`aggregate.traceability` memakai skema
`brebeskab-csirt-evidence-traceability/v1`. Bagian `preparation`
menghubungkan dokumen persiapan dengan aktivitas pada item yang sama dan
menampilkan status dokumen serta status aktivitas terakhir. Setiap hasil di
`aggregate.checklists` membawa ID proyek dan daftar aktivitas pada fase
dan item yang sama. Hubungan tersebut memberi konteks audit. Asal sebuah
bukti tertentu tetap mengikuti referensi eksplisit pada catatan sumber.

Samarkan nilai cookie, token, password, dan informasi sensitif sebelum
menyimpan bukti. Pertahankan atribut dan konteks teknis yang diperlukan
untuk memeriksa hasil.

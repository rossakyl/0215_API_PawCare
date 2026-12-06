const bcrypt = require("bcryptjs");
const pool = require("./db");

async function seed() {
  try {
    // 1. Buat akun default Clinic Admin (SRS Bagian 2.3 & 5.3)
    const hashedPassword = await bcrypt.hash("Admin12345", 10);
    await pool.query(
      `INSERT INTO users (nama, email, no_hp, password, role)
       VALUES ($1, $2, $3, $4, 'admin')
       ON CONFLICT (email) DO NOTHING`,
      ["Admin Klinik PawCare", "admin@pawcare.com", "081234567890", hashedPassword]
    );

    // 2. Isi data awal layanan klinik jika tabel masih kosong (contoh SRS Bagian 3.3.1)
    const cekLayanan = await pool.query("SELECT COUNT(*) FROM layanan");
    if (parseInt(cekLayanan.rows[0].count, 10) === 0) {
      await pool.query(
        `INSERT INTO layanan (nama, kategori, deskripsi, estimasi_tarif)
         VALUES
           ('Pemeriksaan Umum', 'Pemeriksaan', 'Konsultasi dan pemeriksaan kesehatan umum hewan peliharaan oleh dokter hewan.', 75000),
           ('Vaksinasi', 'Vaksinasi', 'Pemberian vaksin rutin untuk pencegahan penyakit menular pada kucing dan anjing.', 150000),
           ('Sterilisasi', 'Tindakan Medis', 'Tindakan operasi sterilisasi aman dengan pemantauan pasca-operasi.', 450000)`
      );
    }

    console.log("Berhasil! Koneksi Supabase sukses & akun Admin siap digunakan.");
    console.log("Email Admin : admin@pawcare.com");
    console.log("Password    : Admin12345");
    process.exit(0);
  } catch (err) {
    console.error("Gagal menjalankan seeder:", err.message);
    process.exit(1);
  }
}

seed();
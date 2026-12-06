# PawCare — Klinik Hewan Reservation & Medical Record System

Aplikasi mobile Android berbasis **Jetpack Compose** dan arsitektur **MVVM** untuk layanan reservasi serta pencatatan rekam medis klinik hewan, terhubung ke **PostgreSQL (Supabase)** melalui **Custom REST API**.

- **Mobile Repository:** https://github.com/rossakyl/0215_PawCare.git
- **Backend API Repository:** https://github.com/rossakyl/0215_API_PawCare.git

---

## Laporan Progres Mingguan

### Minggu 12 (30 November – 6 Desember 2026)
- Menyusun dan menyempurnakan dokumen **Software Requirement Specification (SRS) PawCare v0.1** (5 entitas data, 5 fitur CRUDS penuh, Use Case Diagram, ERD, RAT, Kamus Data, Flow Diagram, Activity Diagram).
- Membuat project database cloud **PostgreSQL di Supabase** beserta 5 tabel relasional (`users`, `hewan`, `layanan`, `reservasi`, dan `rekam_medis`).
- Mengimplementasikan koneksi database (`db.js`) serta *seeder* (`seed.js`) untuk akun default **Clinic Admin** (`admin@pawcare.com`) dengan hashing `bcrypt` dan data awal layanan klinik.
- Mengimplementasikan seluruh endpoint **Backend REST API** (`server.js`) dengan autentikasi **JWT** (*access token* & *refresh token*), otorisasi berbasis *role* (`admin` & `owner`), serta seluruh aturan validasi bisnis sesuai SRS Bab 3 dan Bab 5.
- Melakukan pengujian endpoint dasar dan melakukan *commit* ke repository `0215_API_PawCare`.

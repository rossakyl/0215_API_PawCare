const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const pool = require("./db");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const phoneRegex = /^[0-9]{10,13}$/;

// --- MIDDLEWARE AUTENTIKASI & OTORISASI (SRS Bagian 5.3) ---
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) {
    return res.status(401).json({ message: "Access token diperlukan" });
  }

  jwt.verify(token, process.env.JWT_ACCESS_SECRET, (err, user) => {
    if (err) {
      return res.status(401).json({ message: "Access token tidak valid atau kedaluwarsa" });
    }
    req.user = user; // { id, email, role }
    next();
  });
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Akses ditolak: hanya untuk role admin" });
  }
  next();
}

function generateTokens(user) {
  const payload = { id: user.id, email: user.email, role: user.role };
  const access_token = jwt.sign(payload, process.env.JWT_ACCESS_SECRET, { expiresIn: "15m" });
  const refresh_token = jwt.sign(payload, process.env.JWT_REFRESH_SECRET, { expiresIn: "7d" });
  return { access_token, refresh_token };
}

// Cek status server di browser
app.get("/", (req, res) => {
  res.json({ status: "OK", message: "PawCare REST API berjalan" });
});

// ============================================================================
// 3.1 MANAJEMEN USER (AUTENTIKASI & AKUN)
// ============================================================================

// REQ-AUTH-01, REQ-AUTH-02, REQ-AUTH-03, REQ-AUTH-08
app.post("/register", async (req, res) => {
  try {
    const { nama, email, no_hp, password, konfirmasi_password } = req.body;

    if (!nama || nama.trim().length < 3) {
      return res.status(400).json({ message: "Nama minimal 3 karakter" });
    }
    if (!email || !emailRegex.test(email.trim())) {
      return res.status(400).json({ message: "Format email tidak valid" });
    }
    if (no_hp && no_hp.trim() !== "" && !phoneRegex.test(no_hp.trim())) {
      return res.status(400).json({ message: "Nomor HP harus 10 sampai 13 digit angka" });
    }
    if (!password || password.length < 8) {
      return res.status(400).json({ message: "Password minimal 8 karakter" });
    }
    if (password !== konfirmasi_password) {
      return res.status(400).json({ message: "Konfirmasi password tidak sama dengan password" });
    }

    const existing = await pool.query("SELECT id FROM users WHERE email = $1", [email.trim().toLowerCase()]);
    if (existing.rows.length > 0) {
      return res.status(400).json({ message: "Email sudah terdaftar" });
    }

    const hashed = await bcrypt.hash(password, 10);
    const result = await pool.query(
      `INSERT INTO users (nama, email, no_hp, password, role)
       VALUES ($1, $2, $3, $4, 'owner')
       RETURNING id, nama, email, no_hp, role`,
      [nama.trim(), email.trim().toLowerCase(), no_hp ? no_hp.trim() : null, hashed]
    );

    res.status(201).json({ message: "Registrasi berhasil", user: result.rows[0] });
  } catch (err) {
    res.status(500).json({ message: "Terjadi kesalahan server", error: err.message });
  }
});

// REQ-AUTH-04, REQ-AUTH-05
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: "Email dan password wajib diisi" });
    }

    const result = await pool.query("SELECT * FROM users WHERE email = $1", [email.trim().toLowerCase()]);
    const user = result.rows[0];
    if (!user) {
      return res.status(401).json({ message: "Email atau password salah" });
    }

    const validPass = await bcrypt.compare(password, user.password);
    if (!validPass) {
      return res.status(401).json({ message: "Email atau password salah" });
    }

    const tokens = generateTokens(user);
    res.json({
      ...tokens,
      role: user.role,
      user: { id: user.id, nama: user.nama, email: user.email, no_hp: user.no_hp, role: user.role },
    });
  } catch (err) {
    res.status(500).json({ message: "Terjadi kesalahan server", error: err.message });
  }
});

// REQ-AUTH-06
app.post("/refresh", (req, res) => {
  const { refresh_token } = req.body;
  if (!refresh_token) {
    return res.status(401).json({ message: "Refresh token diperlukan" });
  }

  jwt.verify(refresh_token, process.env.JWT_REFRESH_SECRET, (err, user) => {
    if (err) {
      return res.status(401).json({ message: "Refresh token tidak valid atau kedaluwarsa" });
    }
    const tokens = generateTokens(user);
    res.json({ ...tokens, role: user.role });
  });
});

// REQ-AKN-02 (Lihat profil sendiri)
app.get("/profil", authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, nama, email, no_hp, role, created_at FROM users WHERE id = $1",
      [req.user.id]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat profil", error: err.message });
  }
});

// REQ-AKN-03 (Ubah nama & nomor HP)
app.put("/profil", authenticateToken, async (req, res) => {
  try {
    const { nama, no_hp } = req.body;
    if (!nama || nama.trim().length < 3) {
      return res.status(400).json({ message: "Nama minimal 3 karakter" });
    }
    if (!no_hp || !phoneRegex.test(no_hp.trim())) {
      return res.status(400).json({ message: "Nomor HP harus 10 sampai 13 digit angka" });
    }

    const result = await pool.query(
      `UPDATE users SET nama = $1, no_hp = $2, updated_at = NOW()
       WHERE id = $3 RETURNING id, nama, email, no_hp, role`,
      [nama.trim(), no_hp.trim(), req.user.id]
    );
    res.json({ message: "Profil diperbarui", user: result.rows[0] });
  } catch (err) {
    res.status(500).json({ message: "Gagal memperbarui profil", error: err.message });
  }
});

// REQ-AKN-04 (Hapus akun - ditolak jika masih ada reservasi aktif Menunggu/Disetujui)
app.delete("/profil", authenticateToken, async (req, res) => {
  try {
    const activeRes = await pool.query(
      "SELECT id FROM reservasi WHERE user_id = $1 AND status IN ('Menunggu', 'Disetujui')",
      [req.user.id]
    );
    if (activeRes.rows.length > 0) {
      return res.status(400).json({
        message: "Akun tidak dapat dihapus karena masih memiliki reservasi aktif (Menunggu atau Disetujui)",
      });
    }

    await pool.query("DELETE FROM users WHERE id = $1", [req.user.id]);
    res.json({ message: "Akun dan seluruh data terkait berhasil dihapus" });
  } catch (err) {
    res.status(500).json({ message: "Gagal menghapus akun", error: err.message });
  }
});

// REQ-AKN-02, REQ-AKN-05 (Admin lihat & cari pemilik berdasarkan nama atau email)
app.get("/pemilik", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const q = `%${(req.query.q || "").trim()}%`;
    const result = await pool.query(
      `SELECT id, nama, email, no_hp, role, created_at
       FROM users
       WHERE role = 'owner' AND (nama ILIKE $1 OR email ILIKE $1)
       ORDER BY id DESC`,
      [q]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat daftar pemilik", error: err.message });
  }
});

app.get("/pemilik/:id", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const owner = await pool.query(
      "SELECT id, nama, email, no_hp, role, created_at FROM users WHERE id = $1 AND role = 'owner'",
      [req.params.id]
    );
    if (owner.rows.length === 0) {
      return res.status(404).json({ message: "Pemilik tidak ditemukan" });
    }

    const hewan = await pool.query("SELECT * FROM hewan WHERE user_id = $1 ORDER BY id DESC", [req.params.id]);
    res.json({ ...owner.rows[0], hewan: hewan.rows });
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat detail pemilik", error: err.message });
  }
});

// ============================================================================
// 3.2 MANAJEMEN DATA HEWAN (CRUDS)
// ============================================================================

app.get("/hewan", authenticateToken, async (req, res) => {
  try {
    const q = `%${(req.query.q || "").trim()}%`;
    const result = await pool.query(
      `SELECT * FROM hewan
       WHERE user_id = $1 AND (nama ILIKE $2 OR jenis ILIKE $2)
       ORDER BY id DESC`,
      [req.user.id, q]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat data hewan", error: err.message });
  }
});

app.post("/hewan", authenticateToken, async (req, res) => {
  try {
    const { nama, jenis, umur, berat, foto } = req.body;
    if (!nama || !nama.trim() || !jenis || !jenis.trim()) {
      return res.status(400).json({ message: "Nama dan jenis hewan wajib diisi" });
    }
    if (umur !== null && umur !== undefined && umur !== "" && Number(umur) <= 0) {
      return res.status(400).json({ message: "Umur harus berupa angka positif" });
    }
    if (berat !== null && berat !== undefined && berat !== "" && Number(berat) <= 0) {
      return res.status(400).json({ message: "Berat badan harus berupa angka positif" });
    }

    const result = await pool.query(
      `INSERT INTO hewan (user_id, nama, jenis, umur, berat, foto)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [req.user.id, nama.trim(), jenis.trim(), umur || null, berat || null, foto || null]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal menambah data hewan", error: err.message });
  }
});

app.put("/hewan/:id", authenticateToken, async (req, res) => {
  try {
    const { nama, jenis, umur, berat, foto } = req.body;
    if (!nama || !nama.trim() || !jenis || !jenis.trim()) {
      return res.status(400).json({ message: "Nama dan jenis hewan wajib diisi" });
    }
    if (umur !== null && umur !== undefined && umur !== "" && Number(umur) <= 0) {
      return res.status(400).json({ message: "Umur harus berupa angka positif" });
    }
    if (berat !== null && berat !== undefined && berat !== "" && Number(berat) <= 0) {
      return res.status(400).json({ message: "Berat badan harus berupa angka positif" });
    }

    const result = await pool.query(
      `UPDATE hewan
       SET nama = $1, jenis = $2, umur = $3, berat = $4, foto = $5, updated_at = NOW()
       WHERE id = $6 AND user_id = $7 RETURNING *`,
      [nama.trim(), jenis.trim(), umur || null, berat || null, foto || null, req.params.id, req.user.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Hewan tidak ditemukan" });
    }
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal mengubah data hewan", error: err.message });
  }
});

// REQ-HWN-04: Ditolak jika masih memiliki reservasi aktif
app.delete("/hewan/:id", authenticateToken, async (req, res) => {
  try {
    const activeRes = await pool.query(
      "SELECT id FROM reservasi WHERE hewan_id = $1 AND status IN ('Menunggu', 'Disetujui')",
      [req.params.id]
    );
    if (activeRes.rows.length > 0) {
      return res.status(400).json({ message: "Hewan tidak dapat dihapus karena masih memiliki reservasi aktif" });
    }

    const result = await pool.query(
      "DELETE FROM hewan WHERE id = $1 AND user_id = $2 RETURNING id",
      [req.params.id, req.user.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Hewan tidak ditemukan" });
    }
    res.json({ message: "Data hewan berhasil dihapus" });
  } catch (err) {
    res.status(500).json({ message: "Gagal menghapus data hewan", error: err.message });
  }
});

// ============================================================================
// 3.3 MANAJEMEN LAYANAN DAN TARIF (CRUDS)
// ============================================================================

app.get("/layanan", authenticateToken, async (req, res) => {
  try {
    const q = `%${(req.query.q || "").trim()}%`;
    const result = await pool.query(
      `SELECT * FROM layanan
       WHERE nama ILIKE $1 OR kategori ILIKE $1
       ORDER BY id DESC`,
      [q]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat data layanan", error: err.message });
  }
});

app.post("/layanan", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { nama, kategori, deskripsi, estimasi_tarif } = req.body;
    if (!nama || !nama.trim() || !kategori || !kategori.trim()) {
      return res.status(400).json({ message: "Nama dan kategori layanan wajib diisi" });
    }
    if (!estimasi_tarif || Number(estimasi_tarif) <= 0) {
      return res.status(400).json({ message: "Estimasi tarif harus berupa angka positif" });
    }

    const result = await pool.query(
      `INSERT INTO layanan (nama, kategori, deskripsi, estimasi_tarif)
       VALUES ($1, $2, $3, $4) RETURNING *`,
      [nama.trim(), kategori.trim(), deskripsi || null, Number(estimasi_tarif)]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal menambah layanan", error: err.message });
  }
});

app.put("/layanan/:id", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { nama, kategori, deskripsi, estimasi_tarif } = req.body;
    if (!nama || !nama.trim() || !kategori || !kategori.trim()) {
      return res.status(400).json({ message: "Nama dan kategori layanan wajib diisi" });
    }
    if (!estimasi_tarif || Number(estimasi_tarif) <= 0) {
      return res.status(400).json({ message: "Estimasi tarif harus berupa angka positif" });
    }

    const result = await pool.query(
      `UPDATE layanan
       SET nama = $1, kategori = $2, deskripsi = $3, estimasi_tarif = $4, updated_at = NOW()
       WHERE id = $5 RETURNING *`,
      [nama.trim(), kategori.trim(), deskripsi || null, Number(estimasi_tarif), req.params.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Layanan tidak ditemukan" });
    }
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal mengubah layanan", error: err.message });
  }
});

// REQ-LYN-04: Layanan yang sudah dipakai reservasi tidak boleh dihapus
app.delete("/layanan/:id", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const used = await pool.query("SELECT id FROM reservasi WHERE layanan_id = $1 LIMIT 1", [req.params.id]);
    if (used.rows.length > 0) {
      return res.status(400).json({ message: "Layanan tidak dapat dihapus karena sudah dipakai pada reservasi" });
    }

    const result = await pool.query("DELETE FROM layanan WHERE id = $1 RETURNING id", [req.params.id]);
    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Layanan tidak ditemukan" });
    }
    res.json({ message: "Layanan berhasil dihapus" });
  } catch (err) {
    res.status(500).json({ message: "Gagal menghapus layanan", error: err.message });
  }
});

// ============================================================================
// 3.4 MANAJEMEN RESERVASI
// ============================================================================

app.get("/reservasi", authenticateToken, async (req, res) => {
  try {
    const q = `%${(req.query.q || "").trim()}%`;
    const params = [q];
    let ownerFilter = "";
    if (req.user.role === "owner") {
      ownerFilter = "AND r.user_id = $2";
      params.push(req.user.id);
    }

    const result = await pool.query(
      `SELECT r.*, h.nama AS nama_hewan, h.jenis AS jenis_hewan,
              l.nama AS nama_layanan, l.estimasi_tarif, u.nama AS nama_pemilik
       FROM reservasi r
       JOIN hewan h ON r.hewan_id = h.id
       JOIN layanan l ON r.layanan_id = l.id
       JOIN users u ON r.user_id = u.id
       WHERE (CAST(r.tanggal AS TEXT) ILIKE $1 OR r.status ILIKE $1 OR h.nama ILIKE $1)
       ${ownerFilter}
       ORDER BY r.tanggal DESC, r.jam DESC`,
      params
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat data reservasi", error: err.message });
  }
});

// REQ-RSV-01, REQ-RSV-06, REQ-RSV-07
app.post("/reservasi", authenticateToken, async (req, res) => {
  try {
    const { hewan_id, layanan_id, tanggal, jam, keluhan } = req.body;
    if (!hewan_id || !layanan_id || !tanggal || !jam) {
      return res.status(400).json({ message: "Hewan, layanan, tanggal, dan jam wajib diisi" });
    }
    if (!keluhan || keluhan.trim().length < 5) {
      return res.status(400).json({ message: "Keluhan wajib diisi minimal 5 karakter" });
    }

    const today = new Date().toISOString().split("T")[0];
    if (tanggal < today) {
      return res.status(400).json({ message: "Tanggal reservasi tidak boleh di masa lalu" });
    }

    const petCheck = await pool.query("SELECT id FROM hewan WHERE id = $1 AND user_id = $2", [
      hewan_id,
      req.user.id,
    ]);
    if (petCheck.rows.length === 0) {
      return res.status(403).json({ message: "Hewan bukan milik akun Anda" });
    }

    // REQ-RSV-07: Cegah bentrok jadwal pada tanggal & jam yang sama untuk reservasi aktif
    const conflict = await pool.query(
      `SELECT id FROM reservasi
       WHERE tanggal = $1 AND jam = $2 AND status IN ('Menunggu', 'Disetujui')`,
      [tanggal, jam]
    );
    if (conflict.rows.length > 0) {
      return res.status(409).json({ message: "Slot tanggal dan jam tersebut sudah terisi reservasi lain" });
    }

    const result = await pool.query(
      `INSERT INTO reservasi (user_id, hewan_id, layanan_id, tanggal, jam, keluhan, status)
       VALUES ($1, $2, $3, $4, $5, $6, 'Menunggu') RETURNING *`,
      [req.user.id, hewan_id, layanan_id, tanggal, jam, keluhan.trim()]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal membuat reservasi", error: err.message });
  }
});

// REQ-RSV-03 (Owner ubah tanggal, jam, keluhan saat status Menunggu)
app.put("/reservasi/:id", authenticateToken, async (req, res) => {
  try {
    const { tanggal, jam, keluhan } = req.body;
    const existing = await pool.query("SELECT * FROM reservasi WHERE id = $1 AND user_id = $2", [
      req.params.id,
      req.user.id,
    ]);
    if (existing.rows.length === 0) {
      return res.status(404).json({ message: "Reservasi tidak ditemukan" });
    }
    if (existing.rows[0].status !== "Menunggu") {
      return res.status(400).json({ message: "Reservasi hanya dapat diubah saat status Menunggu" });
    }

    if (!keluhan || keluhan.trim().length < 5) {
      return res.status(400).json({ message: "Keluhan wajib diisi minimal 5 karakter" });
    }
    const today = new Date().toISOString().split("T")[0];
    if (tanggal < today) {
      return res.status(400).json({ message: "Tanggal reservasi tidak boleh di masa lalu" });
    }

    const conflict = await pool.query(
      `SELECT id FROM reservasi
       WHERE tanggal = $1 AND jam = $2 AND status IN ('Menunggu', 'Disetujui') AND id <> $3`,
      [tanggal, jam, req.params.id]
    );
    if (conflict.rows.length > 0) {
      return res.status(409).json({ message: "Slot tanggal dan jam tersebut sudah terisi reservasi lain" });
    }

    const result = await pool.query(
      `UPDATE reservasi SET tanggal = $1, jam = $2, keluhan = $3, updated_at = NOW()
       WHERE id = $4 RETURNING *`,
      [tanggal, jam, keluhan.trim(), req.params.id]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal mengubah reservasi", error: err.message });
  }
});

// REQ-RSV-03, REQ-RSV-08 (Admin ubah status berurutan: Menunggu -> Disetujui/Ditolak -> Selesai)
app.patch("/reservasi/:id/status", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { status } = req.body;
    const current = await pool.query("SELECT status FROM reservasi WHERE id = $1", [req.params.id]);
    if (current.rows.length === 0) {
      return res.status(404).json({ message: "Reservasi tidak ditemukan" });
    }

    const oldStatus = current.rows[0].status;
    const validTransitions = {
      Menunggu: ["Disetujui", "Ditolak"],
      Disetujui: ["Selesai"],
    };

    if (!validTransitions[oldStatus] || !validTransitions[oldStatus].includes(status)) {
      return res.status(400).json({
        message: `Perubahan status tidak valid dari ${oldStatus} ke ${status}`,
      });
    }

    const result = await pool.query(
      "UPDATE reservasi SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING *",
      [status, req.params.id]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal mengubah status reservasi", error: err.message });
  }
});

// REQ-RSV-04 (Owner batal saat Menunggu; Admin hapus reservasi tidak valid)
app.delete("/reservasi/:id", authenticateToken, async (req, res) => {
  try {
    if (req.user.role === "owner") {
      const existing = await pool.query("SELECT status FROM reservasi WHERE id = $1 AND user_id = $2", [
        req.params.id,
        req.user.id,
      ]);
      if (existing.rows.length === 0) {
        return res.status(404).json({ message: "Reservasi tidak ditemukan" });
      }
      if (existing.rows[0].status !== "Menunggu") {
        return res.status(400).json({ message: "Owner hanya dapat membatalkan reservasi berstatus Menunggu" });
      }
      await pool.query("DELETE FROM reservasi WHERE id = $1", [req.params.id]);
      return res.json({ message: "Reservasi berhasil dibatalkan" });
    }

    await pool.query("DELETE FROM reservasi WHERE id = $1", [req.params.id]);
    res.json({ message: "Riwayat reservasi berhasil dihapus" });
  } catch (err) {
    res.status(500).json({ message: "Gagal menghapus reservasi", error: err.message });
  }
});

// ============================================================================
// 3.5 MANAJEMEN REKAM MEDIS
// ============================================================================

app.get("/rekam-medis", authenticateToken, async (req, res) => {
  try {
    const q = `%${(req.query.q || "").trim()}%`;
    const params = [q];
    let ownerFilter = "";
    if (req.user.role === "owner") {
      ownerFilter = "AND r.user_id = $2";
      params.push(req.user.id);
    }

    const result = await pool.query(
      `SELECT rm.*, r.tanggal, r.jam, h.nama AS nama_hewan, h.jenis AS jenis_hewan,
              l.nama AS nama_layanan, u.nama AS nama_pemilik
       FROM rekam_medis rm
       JOIN reservasi r ON rm.reservasi_id = r.id
       JOIN hewan h ON r.hewan_id = h.id
       JOIN layanan l ON r.layanan_id = l.id
       JOIN users u ON r.user_id = u.id
       WHERE h.nama ILIKE $1 ${ownerFilter}
       ORDER BY rm.id DESC`,
      params
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: "Gagal memuat rekam medis", error: err.message });
  }
});

// REQ-RMD-01, REQ-RMD-06 (Admin buat rekam medis untuk reservasi Disetujui -> otomatis Selesai)
app.post("/rekam-medis", authenticateToken, requireAdmin, async (req, res) => {
  const { reservasi_id, diagnosa, tindakan, resep, catatan } = req.body;
  if (!reservasi_id || !diagnosa || !diagnosa.trim() || !tindakan || !tindakan.trim()) {
    return res.status(400).json({ message: "Reservasi, diagnosa, dan tindakan wajib diisi" });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const rsv = await client.query("SELECT status FROM reservasi WHERE id = $1", [reservasi_id]);
    if (rsv.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Reservasi tidak ditemukan" });
    }
    if (rsv.rows[0].status !== "Disetujui") {
      await client.query("ROLLBACK");
      return res.status(400).json({ message: "Rekam medis hanya dapat dibuat untuk reservasi berstatus Disetujui" });
    }

    const inserted = await client.query(
      `INSERT INTO rekam_medis (reservasi_id, diagnosa, tindakan, resep, catatan)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [reservasi_id, diagnosa.trim(), tindakan.trim(), resep || null, catatan || null]
    );
    await client.query("UPDATE reservasi SET status = 'Selesai', updated_at = NOW() WHERE id = $1", [reservasi_id]);
    await client.query("COMMIT");

    res.status(201).json(inserted.rows[0]);
  } catch (err) {
    await client.query("ROLLBACK");
    if (err.code === "23505") {
      return res.status(400).json({ message: "Reservasi ini sudah memiliki rekam medis" });
    }
    res.status(500).json({ message: "Gagal menyimpan rekam medis", error: err.message });
  } finally {
    client.release();
  }
});

app.put("/rekam-medis/:id", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { diagnosa, tindakan, resep, catatan } = req.body;
    if (!diagnosa || !diagnosa.trim() || !tindakan || !tindakan.trim()) {
      return res.status(400).json({ message: "Diagnosa dan tindakan wajib diisi" });
    }

    const result = await pool.query(
      `UPDATE rekam_medis
       SET diagnosa = $1, tindakan = $2, resep = $3, catatan = $4, updated_at = NOW()
       WHERE id = $5 RETURNING *`,
      [diagnosa.trim(), tindakan.trim(), resep || null, catatan || null, req.params.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Rekam medis tidak ditemukan" });
    }
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ message: "Gagal mengubah rekam medis", error: err.message });
  }
});

app.delete("/rekam-medis/:id", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const result = await pool.query("DELETE FROM rekam_medis WHERE id = $1 RETURNING id", [req.params.id]);
    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Rekam medis tidak ditemukan" });
    }
    res.json({ message: "Rekam medis berhasil dihapus" });
  } catch (err) {
    res.status(500).json({ message: "Gagal menghapus rekam medis", error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`PawCare API berjalan di http://localhost:${PORT}`));
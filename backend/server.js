require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { Pool } = require("pg");
const { rateLimit } = require("express-rate-limit");

const app = express();
const PORT = process.env.PORT || 3000;
const MODEL = process.env.AI_MODEL || "openrouter/free";
const ORIGIN = "https://oner5449.github.io";

if (!process.env.JWT_SECRET || !process.env.DATABASE_URL) {
  throw new Error("JWT_SECRET dan DATABASE_URL wajib diatur");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5
});

app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({
  origin: ORIGIN,
  methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json({ limit: "100kb" }));

const registerLimit = rateLimit({ windowMs: 3600000, limit: 5 });
const loginLimit = rateLimit({ windowMs: 900000, limit: 10 });
const chatLimit = rateLimit({ windowMs: 60000, limit: 10 });

function validEmail(email) {
  return typeof email === "string" &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function passwordHash(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function issueToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role },
    process.env.JWT_SECRET,
    {
      expiresIn: "2h",
      issuer: "aureonn-server",
      audience: "aureonn-app"
    }
  );
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role
  };
}

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, service: "AUREONN SERVER", status: "online" });
  } catch {
    res.status(503).json({ ok: false, status: "database offline" });
  }
});

app.post("/auth/register", registerLimit, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = req.body?.password;
    const name = String(req.body?.name || "").trim().slice(0, 60);

    if (!validEmail(email))
      return res.status(400).json({ error: "Email tidak valid" });

    if (typeof password !== "string" ||
        password.length < 10 || password.length > 128)
      return res.status(400).json({ error: "Password harus 10–128 karakter" });

    if (!name)
      return res.status(400).json({ error: "Nama wajib diisi" });

    const salt = crypto.randomBytes(16).toString("hex");
    const user = {
      id: crypto.randomUUID(),
      name,
      email,
      salt,
      passwordHash: passwordHash(password, salt),
      role: "user",
      active: true
    };

    await pool.query(
      `INSERT INTO users
       (id, name, email, salt, password_hash, role, active)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [user.id, user.name, user.email, user.salt,
       user.passwordHash, user.role, user.active]
    );

    res.status(201).json({
      ok: true,
      token: issueToken(user),
      expiresIn: 7200,
      user: publicUser(user)
    });
  } catch (error) {
    if (error.code === "23505")
      return res.status(409).json({ error: "Email sudah terdaftar" });

    console.error("Register error:", error.message);
    res.status(500).json({ error: "Registrasi gagal" });
  }
});

app.post("/auth/login", loginLimit, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = req.body?.password;

    if (!validEmail(email) ||
        typeof password !== "string" || password.length > 128)
      return res.status(400).json({ error: "Email atau password tidak valid" });

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );
    const user = result.rows[0];

    if (!user || !user.active)
      return res.status(401).json({ error: "Email atau password salah" });

    const actual = Buffer.from(passwordHash(password, user.salt), "hex");
    const expected = Buffer.from(user.password_hash, "hex");

    if (actual.length !== expected.length ||
        !crypto.timingSafeEqual(actual, expected))
      return res.status(401).json({ error: "Email atau password salah" });

    res.json({
      ok: true,
      token: issueToken(user),
      expiresIn: 7200,
      user: publicUser(user)
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ error: "Login gagal" });
  }
});

async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";

    const payload = jwt.verify(token, process.env.JWT_SECRET, {
      issuer: "aureonn-server",
      audience: "aureonn-app"
    });

    const result = await pool.query(
      "SELECT id,name,email,role,active FROM users WHERE id=$1",
      [payload.sub]
    );
    const user = result.rows[0];

    if (!user || !user.active)
      return res.status(401).json({ error: "Akun tidak aktif" });

    req.user = publicUser(user);
    next();
  } catch {
    res.status(401).json({ error: "Sesi berakhir, silakan login kembali" });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin")
    return res.status(403).json({ error: "Akses admin diperlukan" });
  next();
}

app.get("/auth/me", authenticate, (req, res) => {
  res.json({ ok: true, user: req.user });
});

app.get("/admin/users", authenticate, requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id,name,email,role,active,created_at
       FROM users ORDER BY created_at DESC`
    );
    res.json({ ok: true, users: result.rows });
  } catch {
    res.status(500).json({ error: "Gagal mengambil pengguna" });
  }
});

app.post("/chat", chatLimit, authenticate, async (req, res) => {
  try {
    if (!process.env.OPENROUTER_API_KEY)
      return res.status(503).json({ error: "AI key not configured" });

    const messages = req.body?.messages;
    if (!Array.isArray(messages) || !messages.length || messages.length > 30)
      return res.status(400).json({ error: "Invalid messages" });

    const safeMessages = messages.map(message => {
      if (!message ||
          !["user", "assistant"].includes(message.role) ||
          typeof message.content !== "string")
        throw new Error("Invalid message");

      return {
        role: message.role,
        content: message.content.slice(0, 12000)
      };
    });

    const response = await fetch(
      "https://openrouter.ai/api/v1/chat/completions",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${process.env.OPENROUTER_API_KEY}`,
          "Content-Type": "application/json",
          "X-Title": "AUREONN"
        },
        body: JSON.stringify({ model: MODEL, messages: safeMessages }),
        signal: AbortSignal.timeout(60000)
      }
    );

    res.status(response.status).json(await response.json());
  } catch (error) {
    console.error("AI error:", error.message);
    res.status(500).json({ error: "AUREONN AI error" });
  }
});

async function start() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name VARCHAR(60) NOT NULL,
      email VARCHAR(254) UNIQUE NOT NULL,
      salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  app.listen(PORT, "0.0.0.0", () => {
    console.log("AUREONN SERVER aktif di port " + PORT);
  });
}

start().catch(error => {
  console.error("Startup gagal:", error.message);
  process.exit(1);
});

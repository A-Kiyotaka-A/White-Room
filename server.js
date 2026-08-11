/**
 * White Room - Authentication Server
 * نظام تسجيل الدخول الآمن
 */

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");

require("dotenv").config();

const app = express();

/**
 * إعدادات أساسية
 */
app.disable("x-powered-by");

app.use(express.json({ limit: "10kb" }));

/**
 * رؤوس أمان أساسية
 */
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});

/**
 * تقديم الملفات الأمامية
 */
app.use(express.static(path.join(__dirname, "public")));

/**
 * التحقق من وجود المتغيرات البيئية الإلزامية
 */
const requiredEnvVariables = ["MONGO_URI", "JWT_SECRET"];

for (const envVariable of requiredEnvVariables) {
  if (!process.env[envVariable]) {
    console.error(`Missing required environment variable: ${envVariable}`);
    process.exit(1);
  }
}

/**
 * نموذج المستخدم
 */
const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true
    },
    passwordHash: {
      type: String,
      required: true
    }
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);

/**
 * آلية صارمة لتحديد محاولات تسجيل الدخول
 */
const loginAttempts = new Map();

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;

setInterval(() => {
  const now = Date.now();

  for (const [key, data] of loginAttempts) {
    if (now - data.first > LOGIN_WINDOW_MS) {
      loginAttempts.delete(key);
    }
  }
}, 60 * 1000).unref();

function loginRateLimiter(req, res, next) {
  const email =
    typeof req.body?.email === "string"
      ? req.body.email.toLowerCase().trim()
      : "";

  const key = `${req.ip}:${email}`;
  const now = Date.now();

  const record = loginAttempts.get(key);

  if (record && now - record.first < LOGIN_WINDOW_MS) {
    if (record.count >= MAX_LOGIN_ATTEMPTS) {
      return res.status(429).json({
        success: false,
        message: "تم إيقاف محاولات تسجيل الدخول مؤقتاً بسبب تكرار المحاولات."
      });
    }

    record.count += 1;
  } else {
    loginAttempts.set(key, {
      first: now,
      count: 1
    });
  }

  req.loginRateKey = key;
  next();
}

function resetLoginAttempts(key) {
  if (key) {
    loginAttempts.delete(key);
  }
}

/**
 * الصفحة الرئيسية للدخول
 */
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "login.html"));
});

/**
 * Health check
 */
app.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok"
  });
});

/**
 * POST /login
 * آلية التحقق من الهوية
 */
app.post("/login", loginRateLimiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (
      typeof email !== "string" ||
      typeof password !== "string" ||
      !email.trim() ||
      !password
    ) {
      return res.status(400).json({
        success: false,
        message: "البريد الإلكتروني وكلمة المرور مطلوبان."
      });
    }

    const normalizedEmail = email.toLowerCase().trim();

    const user = await User.findOne({ email: normalizedEmail });

    if (!user) {
      return res.status(401).json({
        success: false,
        message: "بيانات الدخول غير صحيحة."
      });
    }

    const passwordMatch = await bcrypt.compare(
      password,
      user.passwordHash
    );

    if (!passwordMatch) {
      return res.status(401).json({
        success: false,
        message: "بيانات الدخول غير صحيحة."
      });
    }

    const tokenPayload = {
      sub: user._id.toString(),
      email: user.email
    };

    const token = jwt.sign(
      tokenPayload,
      process.env.JWT_SECRET,
      {
        expiresIn: process.env.JWT_EXPIRES_IN || "1h"
      }
    );

    resetLoginAttempts(req.loginRateKey);

    return res.status(200).json({
      success: true,
      message: "تم تسجيل الدخول بنجاح.",
      token
    });
  } catch (error) {
    console.error("Login error:", error);

    return res.status(500).json({
      success: false,
      message: "حدث خطأ داخلي أثناء معالجة الطلب."
    });
  }
});

/**
 * معالجة الأخطاء العامة
 */
app.use((err, req, res, next) => {
  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({
      success: false,
      message: "بيانات الطلب غير صالحة."
    });
  }

  console.error(err);

  return res.status(500).json({
    success: false,
    message: "حدث خطأ داخلي."
  });
});

/**
 * تشغيل الخادم بعد الاتصال بقاعدة البيانات
 */
const PORT = Number(process.env.PORT) || 3000;

mongoose
  .connect(process.env.MONGO_URI)
  .then(() => {
    console.log("Connected to MongoDB.");

    app.listen(PORT, () => {
      console.log(
        `White Room authentication server running on http://localhost:${PORT}`
      );
    });
  })
  .catch((error) => {
    console.error("MongoDB connection error:", error);
    process.exit(1);
  });

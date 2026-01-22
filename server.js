/**
 * CourseHub mini project
 * - Node.js + Express
 * - MongoDB (Mongoose)
 * - Cloudinary upload
 * - JWT auth + roles (user/teacher/admin)
 * - Courses (paid/free), lessons (youtubeId + text + quiz)
 * - Funds request (screenshot) -> admin approve -> balance increase
 * - Teacher apply (payment proof) -> admin approve -> role=teacher
 * - Follow teacher (subscribersCount)
 * - Messages (threads + messages) + Socket.IO realtime
 *
 * Files: server.js + public/*.html only
 */

require("dotenv").config();

const path = require("path");
const http = require("http");
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const { v2: cloudinary } = require("cloudinary");
const { Server } = require("socket.io");

// -------------------- ENV --------------------
const PORT = Number(process.env.PORT || 3000);
const MONGO_URI = process.env.MONGO_URI || "mongodb+srv://abumafia0:abumafia0@abumafia.h1trttg.mongodb.net/course?appName=abumafia";
const JWT_SECRET = process.env.JWT_SECRET || "supersecret_change_me";

const ADMIN_CARD = process.env.ADMIN_CARD || "8600 0000 0000 0000";

// Cloudinary env
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME || "dh3heagct",
  api_key: process.env.CLOUDINARY_API_KEY || "564992594627199",
  api_secret: process.env.CLOUDINARY_API_SECRET || "GzOEMTuo7k2bwYQjLqcFXyHOu2A"
});

// -------------------- APP --------------------
const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*", methods: ["GET", "POST"] } });

app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// serve public
app.use(express.static(path.join(__dirname, "public")));

// -------------------- DB --------------------
mongoose.set("strictQuery", true);

const userSchema = new mongoose.Schema(
  {
    name: { type: String, default: "" },
    username: { type: String, required: true, unique: true, index: true },
    email: { type: String, default: "", index: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ["user", "teacher", "admin"], default: "user" },
    bio: { type: String, default: "" },
    avatarUrl: { type: String, default: "" },
    balance: { type: Number, default: 0 },
    following: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }], // teachers followed (for user)
    subscribersCount: { type: Number, default: 0 } // for teacher
  },
  { timestamps: true }
);

const lessonSchema = new mongoose.Schema(
  {
    title: { type: String, default: "" },
    youtubeId: { type: String, default: "" },
    text: { type: String, default: "" },
    quiz: [
      {
        q: { type: String, default: "" },
        options: [{ type: String }],
        answerIndex: { type: Number, default: 0 }
      }
    ]
  },
  { _id: false }
);

const courseSchema = new mongoose.Schema(
  {
    teacherId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    title: { type: String, required: true },
    description: { type: String, default: "" },
    category: { type: String, default: "" },
    subcategory: { type: String, default: "" },
    coverImageUrl: { type: String, default: "" },
    isPaid: { type: Boolean, default: false },
    price: { type: Number, default: 0 },

    lessons: [lessonSchema],

    views: { type: Number, default: 0 },
    buyers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }] // who bought (for paid)
  },
  { timestamps: true }
);

const teacherApplicationSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    fullName: { type: String, required: true },
    username: { type: String, required: true },
    bio: { type: String, default: "" },
    subject: { type: String, required: true },
    degreeOrCert: { type: String, required: true },
    paymentAmount: { type: Number, required: true },
    paymentProofUrl: { type: String, required: true },
    status: { type: String, enum: ["pending", "approved", "rejected"], default: "pending" }
  },
  { timestamps: true }
);

const fundRequestSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    amount: { type: Number, required: true },
    proofUrl: { type: String, required: true },
    status: { type: String, enum: ["pending", "approved", "rejected"], default: "pending" }
  },
  { timestamps: true }
);

const threadSchema = new mongoose.Schema(
  {
    participants: [{ type: mongoose.Schema.Types.ObjectId, ref: "User", index: true }],
    lastMessageText: { type: String, default: "" },
    lastMessageAt: { type: Date, default: null }
  },
  { timestamps: true }
);

const messageSchema = new mongoose.Schema(
  {
    threadId: { type: mongoose.Schema.Types.ObjectId, ref: "Thread", required: true, index: true },
    from: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    to: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    text: { type: String, required: true }
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);
const Course = mongoose.model("Course", courseSchema);
const TeacherApplication = mongoose.model("TeacherApplication", teacherApplicationSchema);
const FundRequest = mongoose.model("FundRequest", fundRequestSchema);
const Thread = mongoose.model("Thread", threadSchema);
const Message = mongoose.model("Message", messageSchema);

// -------------------- AUTH UTILS --------------------
function signToken(user) {
  return jwt.sign({ uid: user._id.toString(), role: user.role }, JWT_SECRET, { expiresIn: "30d" });
}

function authMiddleware(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) return res.status(401).json({ ok: false, error: "NO_TOKEN" });

    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // {uid, role}
    next();
  } catch (e) {
    return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ ok: false, error: "NO_AUTH" });
    if (!roles.includes(req.user.role)) return res.status(403).json({ ok: false, error: "FORBIDDEN" });
    next();
  };
}

async function getUserById(uid) {
  return await User.findById(uid).lean();
}

// -------------------- CLOUDINARY UPLOAD --------------------
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8 * 1024 * 1024 } });

function uploadToCloudinaryBuffer(buffer, folder = "coursehub") {
  return new Promise((resolve, reject) => {
    if (!cloudinary.config().cloud_name) {
      return reject(new Error("CLOUDINARY_NOT_CONFIGURED"));
    }
    const stream = cloudinary.uploader.upload_stream(
      { folder, resource_type: "image" },
      (err, result) => {
        if (err) return reject(err);
        resolve(result.secure_url);
      }
    );
    stream.end(buffer);
  });
}

// -------------------- ROUTES --------------------
app.get("/api/health", (req, res) => {
  res.json({ ok: true, adminCard: ADMIN_CARD });
});

// Auth: register
app.post("/api/auth/register", async (req, res) => {
  try {
    const { name = "", username, email = "", password } = req.body || {};
    if (!username || !password) return res.json({ ok: false, error: "MISSING_FIELDS" });

    const u = String(username).trim().toLowerCase();
    if (u.length < 3) return res.json({ ok: false, error: "USERNAME_TOO_SHORT" });
    if (String(password).length < 6) return res.json({ ok: false, error: "PASSWORD_TOO_SHORT" });

    const exists = await User.findOne({ username: u });
    if (exists) return res.json({ ok: false, error: "USERNAME_TAKEN" });

    const passwordHash = await bcrypt.hash(String(password), 10);

    // first admin bootstrap (optional): if ADMIN_BOOTSTRAP=true and no admins, make this user admin
    let role = "user";
    const adminsCount = await User.countDocuments({ role: "admin" });
    if (process.env.ADMIN_BOOTSTRAP === "true" && adminsCount === 0) role = "admin";

    const user = await User.create({
      name: String(name || "").trim(),
      username: u,
      email: String(email || "").trim().toLowerCase(),
      passwordHash,
      role
    });

    const token = signToken(user);
    res.json({
      ok: true,
      token,
      user: {
        id: user._id.toString(),
        name: user.name,
        username: user.username,
        role: user.role,
        balance: user.balance,
        avatarUrl: user.avatarUrl,
        bio: user.bio,
        subscribersCount: user.subscribersCount
      }
    });
  } catch (e) {
    res.json({ ok: false, error: "REGISTER_FAILED" });
  }
});

// Auth: login
app.post("/api/auth/login", async (req, res) => {
  try {
    const { login, password } = req.body || {};
    if (!login || !password) return res.json({ ok: false, error: "MISSING_FIELDS" });

    const q = String(login).trim().toLowerCase();
    const user =
      (await User.findOne({ username: q })) ||
      (q.includes("@") ? await User.findOne({ email: q }) : null);

    if (!user) return res.json({ ok: false, error: "INVALID_CREDENTIALS" });

    const ok = await bcrypt.compare(String(password), user.passwordHash);
    if (!ok) return res.json({ ok: false, error: "INVALID_CREDENTIALS" });

    const token = signToken(user);
    res.json({
      ok: true,
      token,
      user: {
        id: user._id.toString(),
        name: user.name,
        username: user.username,
        role: user.role,
        balance: user.balance,
        avatarUrl: user.avatarUrl,
        bio: user.bio,
        subscribersCount: user.subscribersCount
      }
    });
  } catch (e) {
    res.json({ ok: false, error: "LOGIN_FAILED" });
  }
});

// Auth: me
app.get("/api/auth/me", authMiddleware, async (req, res) => {
  const user = await User.findById(req.user.uid).lean();
  if (!user) return res.status(401).json({ ok: false, error: "NO_USER" });

  res.json({
    ok: true,
    user: {
      id: user._id.toString(),
      name: user.name,
      username: user.username,
      role: user.role,
      balance: user.balance,
      avatarUrl: user.avatarUrl,
      bio: user.bio,
      subscribersCount: user.subscribersCount
    }
  });
});

// Profile update (name,bio,avatarUrl)
app.put("/api/profile", authMiddleware, async (req, res) => {
  try {
    const { name, bio, avatarUrl } = req.body || {};
    const update = {};
    if (typeof name === "string") update.name = name.trim().slice(0, 80);
    if (typeof bio === "string") update.bio = bio.trim().slice(0, 500);
    if (typeof avatarUrl === "string") update.avatarUrl = avatarUrl.trim().slice(0, 500);

    const user = await User.findByIdAndUpdate(req.user.uid, update, { new: true }).lean();
    if (!user) return res.json({ ok: false, error: "NO_USER" });

    res.json({
      ok: true,
      user: {
        id: user._id.toString(),
        name: user.name,
        username: user.username,
        role: user.role,
        balance: user.balance,
        avatarUrl: user.avatarUrl,
        bio: user.bio,
        subscribersCount: user.subscribersCount
      }
    });
  } catch (e) {
    res.json({ ok: false, error: "PROFILE_UPDATE_FAILED" });
  }
});

// Public user profile
app.get("/api/users/:username", async (req, res) => {
  try {
    const username = String(req.params.username || "").trim().toLowerCase();
    const user = await User.findOne({ username }).lean();
    if (!user) return res.json({ ok: false, error: "NOT_FOUND" });

    res.json({
      ok: true,
      profile: {
        id: user._id.toString(),
        name: user.name,
        username: user.username,
        bio: user.bio,
        avatarUrl: user.avatarUrl,
        role: user.role,
        subscribersCount: user.subscribersCount
      }
    });
  } catch (e) {
    res.json({ ok: false, error: "FAILED" });
  }
});

// Follow / unfollow teacher
app.post("/api/users/:username/follow", authMiddleware, async (req, res) => {
  try {
    const me = await User.findById(req.user.uid);
    if (!me) return res.status(401).json({ ok: false, error: "NO_USER" });

    const username = String(req.params.username || "").trim().toLowerCase();
    const teacher = await User.findOne({ username });
    if (!teacher) return res.json({ ok: false, error: "NOT_FOUND" });
    if (teacher.role !== "teacher") return res.json({ ok: false, error: "NOT_TEACHER" });

    const tid = teacher._id.toString();
    const already = me.following.some((x) => x.toString() === tid);

    let following;
    if (already) {
      me.following = me.following.filter((x) => x.toString() !== tid);
      teacher.subscribersCount = Math.max(0, (teacher.subscribersCount || 0) - 1);
      following = false;
    } else {
      me.following.push(teacher._id);
      teacher.subscribersCount = (teacher.subscribersCount || 0) + 1;
      following = true;
    }

    await me.save();
    await teacher.save();

    res.json({ ok: true, following, subscribersCount: teacher.subscribersCount });
  } catch (e) {
    res.json({ ok: false, error: "FOLLOW_FAILED" });
  }
});

// Upload (Cloudinary)
app.post("/api/upload", authMiddleware, upload.single("file"), async (req, res) => {
  try {
    if (!req.file) return res.json({ ok: false, error: "NO_FILE" });
    const url = await uploadToCloudinaryBuffer(req.file.buffer, "coursehub");
    res.json({ ok: true, url });
  } catch (e) {
    res.json({ ok: false, error: e.message || "UPLOAD_FAILED" });
  }
});

// Public stats
app.get("/api/public/stats", async (req, res) => {
  const courses = await Course.countDocuments();
  const users = await User.countDocuments();
  res.json({ ok: true, courses, users });
});

// Courses list (public)
app.get("/api/courses", async (req, res) => {
  try {
    const { q = "", category = "", subcategory = "" } = req.query || {};
    const filter = {};
    if (category) filter.category = String(category).trim();
    if (subcategory) filter.subcategory = String(subcategory).trim();
    if (q) {
      const re = new RegExp(String(q).trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
      filter.$or = [{ title: re }, { description: re }];
    }

    const courses = await Course.find(filter)
      .sort({ createdAt: -1 })
      .limit(200)
      .populate("teacherId", "username avatarUrl bio role subscribersCount")
      .lean();

    res.json({
      ok: true,
      courses: courses.map((c) => ({
        _id: c._id.toString(),
        teacherId: c.teacherId ? { username: c.teacherId.username, avatarUrl: c.teacherId.avatarUrl, bio: c.teacherId.bio } : null,
        title: c.title,
        description: c.description,
        category: c.category,
        subcategory: c.subcategory,
        coverImageUrl: c.coverImageUrl,
        isPaid: c.isPaid,
        price: c.price,
        views: c.views,
        createdAt: c.createdAt
      }))
    });
  } catch (e) {
    res.json({ ok: false, error: "COURSES_LIST_FAILED" });
  }
});

// Course detail (public) + view++
app.get("/api/courses/:id", async (req, res) => {
  try {
    const id = req.params.id;
    const course = await Course.findByIdAndUpdate(id, { $inc: { views: 1 } }, { new: true })
      .populate("teacherId", "username avatarUrl bio role subscribersCount name")
      .lean();

    if (!course) return res.json({ ok: false, error: "NOT_FOUND" });

    res.json({
      ok: true,
      course: {
        _id: course._id.toString(),
        title: course.title,
        description: course.description,
        category: course.category,
        subcategory: course.subcategory,
        coverImageUrl: course.coverImageUrl,
        isPaid: course.isPaid,
        price: course.price,
        views: course.views,
        createdAt: course.createdAt,
        teacher: course.teacherId
          ? {
              id: course.teacherId._id.toString(),
              username: course.teacherId.username,
              avatarUrl: course.teacherId.avatarUrl,
              bio: course.teacherId.bio,
              role: course.teacherId.role,
              name: course.teacherId.name,
              subscribersCount: course.teacherId.subscribersCount
            }
          : null,
        lessons: (course.lessons || []).map((l) => ({
          title: l.title,
          youtubeId: l.youtubeId,
          text: l.text,
          quiz: (l.quiz || []).map((q) => ({
            q: q.q,
            options: q.options,
            answerIndex: q.answerIndex
          }))
        }))
      }
    });
  } catch (e) {
    res.json({ ok: false, error: "COURSE_GET_FAILED" });
  }
});

// Buy course (paid)
app.post("/api/courses/:id/buy", authMiddleware, async (req, res) => {
  try {
    const uid = req.user.uid;
    const course = await Course.findById(req.params.id);
    if (!course) return res.json({ ok: false, error: "NOT_FOUND" });
    if (!course.isPaid || course.price <= 0) return res.json({ ok: false, error: "NOT_PAID" });

    const user = await User.findById(uid);
    if (!user) return res.status(401).json({ ok: false, error: "NO_USER" });

    const already = (course.buyers || []).some((x) => x.toString() === uid);
    if (already) return res.json({ ok: true, balance: user.balance, already: true });

    if ((user.balance || 0) < course.price) return res.json({ ok: false, error: "INSUFFICIENT_BALANCE" });

    user.balance -= course.price;

    // teacher earnings: simplest demo -> add to teacher balance
    const teacher = await User.findById(course.teacherId);
    if (teacher) teacher.balance = (teacher.balance || 0) + course.price;

    course.buyers.push(user._id);

    await user.save();
    if (teacher) await teacher.save();
    await course.save();

    res.json({ ok: true, balance: user.balance });
  } catch (e) {
    res.json({ ok: false, error: "BUY_FAILED" });
  }
});

// -------------------- FUNDS --------------------
app.post("/api/funds/request", authMiddleware, async (req, res) => {
  try {
    const { amount, proofUrl } = req.body || {};
    const a = Number(amount || 0);
    if (!a || a < 1) return res.json({ ok: false, error: "INVALID_AMOUNT" });
    if (!proofUrl) return res.json({ ok: false, error: "NO_PROOF" });

    const fr = await FundRequest.create({
      userId: req.user.uid,
      amount: a,
      proofUrl: String(proofUrl).trim(),
      status: "pending"
    });

    res.json({ ok: true, requestId: fr._id.toString() });
  } catch (e) {
    res.json({ ok: false, error: "FUNDS_REQUEST_FAILED" });
  }
});

// -------------------- TEACHER APPLY --------------------
app.post("/api/teacher/apply", authMiddleware, async (req, res) => {
  try {
    const uid = req.user.uid;
    const me = await User.findById(uid);
    if (!me) return res.status(401).json({ ok: false, error: "NO_USER" });
    if (me.role === "teacher") return res.json({ ok: false, error: "ALREADY_TEACHER" });
    if (me.role === "admin") return res.json({ ok: false, error: "ALREADY_ADMIN" });

    const pending = await TeacherApplication.findOne({ userId: uid, status: "pending" }).lean();
    if (pending) return res.json({ ok: false, error: "ALREADY_PENDING" });

    const { fullName, username, bio, subject, degreeOrCert, paymentAmount, paymentProofUrl } = req.body || {};
    if (!fullName || !username || !subject || !degreeOrCert || !paymentAmount || !paymentProofUrl) {
      return res.json({ ok: false, error: "MISSING_FIELDS" });
    }

    // validate username match (basic)
    const u = String(username).trim().toLowerCase();
    if (u !== me.username) return res.json({ ok: false, error: "USERNAME_MISMATCH" });

    await TeacherApplication.create({
      userId: uid,
      fullName: String(fullName).trim().slice(0, 80),
      username: u,
      bio: String(bio || "").trim().slice(0, 500),
      subject: String(subject).trim().slice(0, 60),
      degreeOrCert: String(degreeOrCert).trim().slice(0, 120),
      paymentAmount: Number(paymentAmount || 0),
      paymentProofUrl: String(paymentProofUrl).trim(),
      status: "pending"
    });

    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "APPLY_FAILED" });
  }
});

// -------------------- TEACHER PANEL API --------------------
app.get("/api/teacher/courses", authMiddleware, requireRole("teacher", "admin"), async (req, res) => {
  try {
    const uid = req.user.uid;
    const filter = req.user.role === "admin" ? {} : { teacherId: uid };

    const courses = await Course.find(filter)
      .sort({ createdAt: -1 })
      .lean();

    res.json({
      ok: true,
      courses: courses.map((c) => ({
        _id: c._id.toString(),
        title: c.title,
        description: c.description,
        category: c.category,
        subcategory: c.subcategory,
        coverImageUrl: c.coverImageUrl,
        isPaid: c.isPaid,
        price: c.price,
        views: c.views,
        createdAt: c.createdAt
      }))
    });
  } catch (e) {
    res.json({ ok: false, error: "TEACHER_COURSES_FAILED" });
  }
});

app.post("/api/teacher/courses", authMiddleware, requireRole("teacher", "admin"), async (req, res) => {
  try {
    const uid = req.user.uid;
    const { title, description, category, subcategory, coverImageUrl = "", isPaid = false, price = 0, lessons = [] } = req.body || {};

    if (!title || !category || !subcategory) return res.json({ ok: false, error: "MISSING_FIELDS" });
    if (!Array.isArray(lessons) || lessons.length < 1) return res.json({ ok: false, error: "NO_LESSONS" });

    const normalizedLessons = lessons.map((l) => ({
      title: String(l.title || "").slice(0, 120),
      youtubeId: String(l.youtubeId || "").slice(0, 40),
      text: String(l.text || "").slice(0, 8000),
      quiz: Array.isArray(l.quiz)
        ? l.quiz.slice(0, 50).map((q) => ({
            q: String(q.q || "").slice(0, 240),
            options: Array.isArray(q.options) ? q.options.slice(0, 8).map((x) => String(x).slice(0, 200)) : [],
            answerIndex: Number.isFinite(q.answerIndex) ? q.answerIndex : 0
          }))
        : []
    }));

    const paid = Boolean(isPaid);
    const p = paid ? Number(price || 0) : 0;
    if (paid && p <= 0) return res.json({ ok: false, error: "INVALID_PRICE" });

    const course = await Course.create({
      teacherId: uid,
      title: String(title).trim().slice(0, 120),
      description: String(description || "").trim().slice(0, 1000),
      category: String(category).trim().slice(0, 40),
      subcategory: String(subcategory).trim().slice(0, 40),
      coverImageUrl: String(coverImageUrl || "").trim().slice(0, 500),
      isPaid: paid,
      price: p,
      lessons: normalizedLessons
    });

    res.json({ ok: true, id: course._id.toString() });
  } catch (e) {
    res.json({ ok: false, error: "COURSE_CREATE_FAILED" });
  }
});

app.delete("/api/teacher/courses/:id", authMiddleware, requireRole("teacher", "admin"), async (req, res) => {
  try {
    const uid = req.user.uid;
    const course = await Course.findById(req.params.id);
    if (!course) return res.json({ ok: false, error: "NOT_FOUND" });

    if (req.user.role !== "admin" && course.teacherId.toString() !== uid) {
      return res.status(403).json({ ok: false, error: "FORBIDDEN" });
    }

    await Course.deleteOne({ _id: course._id });
    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "COURSE_DELETE_FAILED" });
  }
});

app.get("/api/teacher/analytics", authMiddleware, requireRole("teacher", "admin"), async (req, res) => {
  try {
    const uid = req.user.uid;
    const filter = req.user.role === "admin" ? {} : { teacherId: uid };

    const courses = await Course.find(filter).lean();
    const stats = {
      courses: courses.length,
      views: courses.reduce((a, c) => a + Number(c.views || 0), 0),
      sales: courses.reduce((a, c) => a + (Array.isArray(c.buyers) ? c.buyers.length : 0), 0)
    };

    res.json({ ok: true, stats });
  } catch (e) {
    res.json({ ok: false, error: "ANALYTICS_FAILED" });
  }
});

// -------------------- ADMIN --------------------
app.get("/api/admin/overview", authMiddleware, requireRole("admin"), async (req, res) => {
  const users = await User.countDocuments();
  const courses = await Course.countDocuments();
  const pendingApplies = await TeacherApplication.countDocuments({ status: "pending" });
  const pendingFunds = await FundRequest.countDocuments({ status: "pending" });
  res.json({ ok: true, overview: { users, courses, pendingApplies, pendingFunds } });
});

app.get("/api/admin/teacher-applications", authMiddleware, requireRole("admin"), async (req, res) => {
  const applications = await TeacherApplication.find({ status: "pending" }).sort({ createdAt: -1 }).lean();
  res.json({
    ok: true,
    applications: applications.map((a) => ({
      _id: a._id.toString(),
      userId: a.userId.toString(),
      fullName: a.fullName,
      username: a.username,
      bio: a.bio,
      subject: a.subject,
      degreeOrCert: a.degreeOrCert,
      paymentAmount: a.paymentAmount,
      paymentProofUrl: a.paymentProofUrl,
      status: a.status
    }))
  });
});

app.post("/api/admin/teacher-applications/:id/approve", authMiddleware, requireRole("admin"), async (req, res) => {
  try {
    const appx = await TeacherApplication.findById(req.params.id);
    if (!appx) return res.json({ ok: false, error: "NOT_FOUND" });
    if (appx.status !== "pending") return res.json({ ok: false, error: "NOT_PENDING" });

    appx.status = "approved";
    await appx.save();

    await User.findByIdAndUpdate(appx.userId, { role: "teacher" });

    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "APPROVE_FAILED" });
  }
});

app.post("/api/admin/teacher-applications/:id/reject", authMiddleware, requireRole("admin"), async (req, res) => {
  try {
    const appx = await TeacherApplication.findById(req.params.id);
    if (!appx) return res.json({ ok: false, error: "NOT_FOUND" });
    if (appx.status !== "pending") return res.json({ ok: false, error: "NOT_PENDING" });

    appx.status = "rejected";
    await appx.save();

    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "REJECT_FAILED" });
  }
});

app.get("/api/admin/funds", authMiddleware, requireRole("admin"), async (req, res) => {
  const requests = await FundRequest.find({ status: "pending" })
    .sort({ createdAt: -1 })
    .populate("userId", "username")
    .lean();

  res.json({
    ok: true,
    requests: requests.map((f) => ({
      _id: f._id.toString(),
      amount: f.amount,
      proofUrl: f.proofUrl,
      status: f.status,
      user: f.userId ? { username: f.userId.username } : null
    }))
  });
});

app.post("/api/admin/funds/:id/approve", authMiddleware, requireRole("admin"), async (req, res) => {
  try {
    const fr = await FundRequest.findById(req.params.id);
    if (!fr) return res.json({ ok: false, error: "NOT_FOUND" });
    if (fr.status !== "pending") return res.json({ ok: false, error: "NOT_PENDING" });

    fr.status = "approved";
    await fr.save();

    await User.findByIdAndUpdate(fr.userId, { $inc: { balance: fr.amount } });

    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "APPROVE_FAILED" });
  }
});

app.post("/api/admin/funds/:id/reject", authMiddleware, requireRole("admin"), async (req, res) => {
  try {
    const fr = await FundRequest.findById(req.params.id);
    if (!fr) return res.json({ ok: false, error: "NOT_FOUND" });
    if (fr.status !== "pending") return res.json({ ok: false, error: "NOT_PENDING" });

    fr.status = "rejected";
    await fr.save();

    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "REJECT_FAILED" });
  }
});

app.get("/api/admin/users", authMiddleware, requireRole("admin"), async (req, res) => {
  const users = await User.find().sort({ createdAt: -1 }).limit(500).lean();
  res.json({
    ok: true,
    users: users.map((u) => ({
      _id: u._id.toString(),
      username: u.username,
      role: u.role,
      balance: u.balance,
      subscribersCount: u.subscribersCount
    }))
  });
});

app.delete("/api/admin/users/:id", authMiddleware, requireRole("admin"), async (req, res) => {
  try {
    const id = req.params.id;
    await Course.deleteMany({ teacherId: id }); // teacher courses
    await TeacherApplication.deleteMany({ userId: id });
    await FundRequest.deleteMany({ userId: id });

    // messages cleanup
    const threads = await Thread.find({ participants: id }).lean();
    const threadIds = threads.map((t) => t._id);
    if (threadIds.length) await Message.deleteMany({ threadId: { $in: threadIds } });
    await Thread.deleteMany({ participants: id });

    await User.deleteOne({ _id: id });
    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "USER_DELETE_FAILED" });
  }
});

app.get("/api/admin/courses", authMiddleware, requireRole("admin"), async (req, res) => {
  const courses = await Course.find()
    .sort({ createdAt: -1 })
    .limit(800)
    .populate("teacherId", "username")
    .lean();

  res.json({
    ok: true,
    courses: courses.map((c) => ({
      _id: c._id.toString(),
      title: c.title,
      category: c.category,
      subcategory: c.subcategory,
      isPaid: c.isPaid,
      price: c.price,
      views: c.views,
      teacher: c.teacherId ? { username: c.teacherId.username } : null
    }))
  });
});

app.delete("/api/admin/courses/:id", authMiddleware, requireRole("admin"), async (req, res) => {
  try {
    await Course.deleteOne({ _id: req.params.id });
    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, error: "COURSE_DELETE_FAILED" });
  }
});

// -------------------- MESSAGES --------------------

// get or create thread between me and other user
async function getOrCreateThread(uidA, uidB) {
  const a = uidA.toString();
  const b = uidB.toString();

  // find thread with both participants
  let t = await Thread.findOne({ participants: { $all: [a, b] } });
  if (t) return t;

  t = await Thread.create({ participants: [a, b], lastMessageText: "", lastMessageAt: null });
  return t;
}

// threads list
app.get("/api/messages/threads", authMiddleware, async (req, res) => {
  try {
    const uid = req.user.uid;
    const threads = await Thread.find({ participants: uid }).sort({ lastMessageAt: -1, updatedAt: -1 }).limit(200).lean();
    const my = await User.findById(uid).lean();
    if (!my) return res.status(401).json({ ok: false, error: "NO_USER" });

    // collect other ids
    const otherIds = [];
    threads.forEach((t) => {
      const other = (t.participants || []).find((p) => p.toString() !== uid);
      if (other) otherIds.push(other);
    });

    const others = await User.find({ _id: { $in: otherIds } }, "username avatarUrl").lean();
    const map = new Map(others.map((u) => [u._id.toString(), u]));

    res.json({
      ok: true,
      threads: threads.map((t) => {
        const otherId = (t.participants || []).find((p) => p.toString() !== uid);
        const other = otherId ? map.get(otherId.toString()) : null;
        return {
          threadId: t._id.toString(),
          lastMessageText: t.lastMessageText || "",
          lastMessageAt: t.lastMessageAt,
          other: other
            ? { id: other._id.toString(), username: other.username, avatarUrl: other.avatarUrl }
            : { id: "", username: "unknown", avatarUrl: "" }
        };
      })
    });
  } catch (e) {
    res.json({ ok: false, error: "THREADS_FAILED" });
  }
});

// messages with user
app.get("/api/messages/with/:username", authMiddleware, async (req, res) => {
  try {
    const uid = req.user.uid;
    const otherUsername = String(req.params.username || "").trim().toLowerCase();
    const other = await User.findOne({ username: otherUsername }).lean();
    if (!other) return res.json({ ok: false, error: "NOT_FOUND" });

    const thread = await getOrCreateThread(uid, other._id);
    const messages = await Message.find({ threadId: thread._id }).sort({ createdAt: 1 }).limit(500).lean();

    res.json({
      ok: true,
      threadId: thread._id.toString(),
      messages: messages.map((m) => ({
        _id: m._id.toString(),
        threadId: m.threadId.toString(),
        from: m.from.toString(),
        to: m.to.toString(),
        text: m.text,
        createdAt: m.createdAt
      }))
    });
  } catch (e) {
    res.json({ ok: false, error: "MESSAGES_LOAD_FAILED" });
  }
});

// send message
app.post("/api/messages/send", authMiddleware, async (req, res) => {
  try {
    const uid = req.user.uid;
    const { toUsername, text } = req.body || {};
    const t = String(text || "").trim();
    if (!toUsername || !t) return res.json({ ok: false, error: "MISSING_FIELDS" });

    const other = await User.findOne({ username: String(toUsername).trim().toLowerCase() });
    if (!other) return res.json({ ok: false, error: "NOT_FOUND" });

    const thread = await getOrCreateThread(uid, other._id);

    const msg = await Message.create({
      threadId: thread._id,
      from: uid,
      to: other._id,
      text: t.slice(0, 4000)
    });

    thread.lastMessageText = msg.text.slice(0, 300);
    thread.lastMessageAt = new Date();
    await thread.save();

    const payload = {
      message: {
        _id: msg._id.toString(),
        threadId: thread._id.toString(),
        from: uid.toString(),
        to: other._id.toString(),
        text: msg.text,
        createdAt: msg.createdAt
      }
    };

    // realtime push to both
    emitToUser(uid.toString(), "message:new", payload);
    emitToUser(other._id.toString(), "message:new", payload);

    res.json({ ok: true, id: msg._id.toString() });
  } catch (e) {
    res.json({ ok: false, error: "SEND_FAILED" });
  }
});

// -------------------- SOCKET.IO --------------------
const online = new Map(); // uid -> Set(socketId)

function addOnline(uid, sid) {
  if (!online.has(uid)) online.set(uid, new Set());
  online.get(uid).add(sid);
}

function removeOnline(uid, sid) {
  if (!online.has(uid)) return;
  online.get(uid).delete(sid);
  if (online.get(uid).size === 0) online.delete(uid);
}

function emitToUser(uid, event, payload) {
  const set = online.get(uid);
  if (!set) return;
  for (const sid of set) io.to(sid).emit(event, payload);
}

io.on("connection", (socket) => {
  let authedUid = null;

  socket.on("auth", async ({ token }) => {
    try {
      const payload = jwt.verify(String(token || ""), JWT_SECRET);
      authedUid = payload.uid;
      addOnline(authedUid, socket.id);
      socket.emit("auth:ok", { uid: authedUid });

      // optional: broadcast status to contacts could be added (not required)
    } catch (e) {
      socket.emit("auth:fail");
    }
  });

  socket.on("typing", ({ to }) => {
    if (!authedUid) return;
    const toUid = String(to || "");
    if (!toUid) return;
    emitToUser(toUid, "typing", { from: authedUid });
  });

  socket.on("disconnect", () => {
    if (authedUid) removeOnline(authedUid, socket.id);
  });
});

// -------------------- SEED (optional) --------------------
async function ensureAdminAndDemo() {
  // Create demo admin if none exists and env ADMIN_DEMO=true
  const admins = await User.countDocuments({ role: "admin" });
  if (admins === 0 && process.env.ADMIN_DEMO === "true") {
    const passwordHash = await bcrypt.hash("admin123", 10);
    await User.create({
      name: "Admin",
      username: "admin@local",
      email: "admin@local",
      passwordHash,
      role: "admin",
      bio: "System admin",
      balance: 0
    });
    console.log("✅ Demo admin created: admin@local / admin123");
  }
}

// -------------------- START --------------------
(async () => {
  try {
    await mongoose.connect(MONGO_URI);
    console.log("✅ MongoDB connected:", MONGO_URI);

    await ensureAdminAndDemo();

    server.listen(PORT, () => {
      console.log(`✅ Server running: http://localhost:${PORT}`);
      console.log(`✅ Admin card: ${ADMIN_CARD}`);
    });
  } catch (e) {
    console.error("❌ Startup error:", e);
    process.exit(1);
  }
})();

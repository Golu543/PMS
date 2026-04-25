const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cors());

const SECRET = "secret123";

// ===============================
// DATABASE
// ===============================
mongoose.connect('mongodb://127.0.0.1:27017/pms')
  .then(() => console.log("MongoDB Connected"))
  .catch(err => console.log(err));

// ===============================
// MODELS
// ===============================
const User = mongoose.model('User', new mongoose.Schema({
  email: String,
  password: String,
  role: String
}));

const Job = mongoose.model('Job', new mongoose.Schema({
  company: String,
  role: String,
  ctc: String,
  minCGPA: Number
}));

const Application = mongoose.model('Application', new mongoose.Schema({
  studentId: String,
  jobId: String,
  status: { type: String, default: 'applied' }
}));

// ===============================
// MIDDLEWARE
// ===============================
const authMiddleware = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "No token" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid token" });
  }
};

const adminMiddleware = (req, res, next) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Access denied" });
  }
  next();
};

// ===============================
// AUTH ROUTES
// ===============================
app.post('/signup', async (req, res) => {
  try {
    const { email, password, role } = req.body;

    const existing = await User.findOne({ email });
    if (existing) {
      return res.json({ message: "User already exists" });
    }

    const hashed = await bcrypt.hash(password, 10);

    const user = new User({ email, password: hashed, role });
    await user.save();

    res.json({ message: "User created" });

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: "Wrong password" });

    const token = jwt.sign(
      { id: user._id, role: user.role },
      SECRET,
      { expiresIn: "1d" }
    );

    res.json({ token });

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ===============================
// JOB ROUTES (SECURE 🔐)
// ===============================

// ADD JOB (ADMIN ONLY)
app.post('/job', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const { company, role, ctc, minCGPA } = req.body;

    if (!company || !role || !ctc || !minCGPA) {
      return res.status(400).json({ message: "Fill all fields" });
    }

    const job = new Job({
      company,
      role,
      ctc,
      minCGPA: Number(minCGPA)
    });

    await job.save();

    res.json(job);

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET JOBS (PUBLIC)
app.get('/jobs', async (req, res) => {
  try {
    const jobs = await Job.find();
    res.json(jobs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE JOB (ADMIN ONLY ✅ FIXED)
app.delete('/job/:id', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const deleted = await Job.findByIdAndDelete(req.params.id);

    if (!deleted) {
      return res.status(404).json({ message: "Job not found" });
    }

    res.json({ message: "Job deleted successfully" });

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ===============================
// APPLY (STUDENT)
// ===============================
app.post('/apply', authMiddleware, async (req, res) => {
  try {
    const studentId = req.user.id;
    const { jobId } = req.body;

    const existing = await Application.findOne({ studentId, jobId });
    if (existing) {
      return res.json({ message: "Already applied" });
    }

    const job = await Job.findById(jobId);
    if (!job) {
      return res.json({ message: "Job not found" });
    }

    if (job.minCGPA > 9) {
      return res.json({ message: "Not eligible" });
    }

    const application = new Application({ studentId, jobId });
    await application.save();

    res.json(application);

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ===============================
// ADMIN VIEW
// ===============================
app.get('/applications', authMiddleware, adminMiddleware, async (req, res) => {
  const apps = await Application.find();
  res.json(apps);
});

app.get('/job/:id/applicants', authMiddleware, adminMiddleware, async (req, res) => {
  const apps = await Application.find({ jobId: req.params.id });
  res.json(apps);
});

// ===============================
// SERVER
// ===============================
app.listen(5000, () => console.log("Server running on port 5000"));
import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import cors from 'cors';
import UAParser from 'ua-parser-js';
import path from 'path';
import { fileURLToPath } from 'url';

//setup dotenv in development
if (process.env.NODE_ENV !== 'production') {
  import('dotenv').then(dotenv => dotenv.config());
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ─── Environment ────────────────────────────────────────────────────────────
const PORT        = process.env.PORT        || 3000;
const MONGO_URI   = process.env.MONGO_URI   || '';
const JWT_SECRET  = process.env.JWT_SECRET  || 'change_this_secret_in_production';
const JWT_EXPIRES = process.env.JWT_EXPIRES || '7d';

// ─── Mongoose Models ─────────────────────────────────────────────────────────
const UserSchema = new mongoose.Schema({
  email:    { type: String, required: true, unique: true, index: true },
  username: { type: String },
  password: { type: String, required: true }
}, { timestamps: true });

const ProjectSchema = new mongoose.Schema({
  owner:       { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  projectId:   { type: String, required: true, unique: true, index: true },
  projectName: { type: String, required: true },
  startDate:   { type: Date, default: Date.now },
  upTime:      { type: Number, default: 0 },
  active:      { type: Boolean, default: true }
}, { timestamps: true });

const VisitSchema = new mongoose.Schema({
  project:    { type: mongoose.Schema.Types.ObjectId, ref: 'Project', required: true, index: true },
  identifier: { type: String, required: true },
  timestamp:  { type: Date, default: Date.now },
  city:       { type: String, default: '' },
  ua:         { type: String, default: '' },
  page:       { type: String, default: '/' },
  referrer:   { type: String, default: '' }
}, { timestamps: true });

VisitSchema.index({ project: 1, identifier: 1 });
VisitSchema.index({ project: 1, timestamp: -1 });

const User    = mongoose.model('User',    UserSchema);
const Project = mongoose.model('Project', ProjectSchema);
const Visit   = mongoose.model('Visit',   VisitSchema);

// ─── App Setup ───────────────────────────────────────────────────────────────
const app = express();

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      styleSrc:   ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com', 'https://fonts.gstatic.com'],
      fontSrc:    ["'self'", 'https://fonts.gstatic.com'],
      imgSrc:     ["'self'", 'data:', 'https:'],
    }
  }
}));
app.use(cors({ origin: process.env.CORS_ORIGIN || '*', credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// ─── Rate Limiters ───────────────────────────────────────────────────────────
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 min
  max: 20,
  message: { error: 'Too many requests, please try again later.' }
});

const trackLimiter = rateLimit({
  windowMs: 60 * 1000,       // 1 min
  max: 300,
  message: { error: 'Rate limit exceeded.' }
});

// ─── Helpers ─────────────────────────────────────────────────────────────────
function signToken(userId) {
  return jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
}

function setAuthCookie(res, token) {
  res.cookie('ccm_token', token, {
    httpOnly: true,
    secure:   process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge:   7 * 24 * 60 * 60 * 1000 // 7 days
  });
}

// ─── Auth Middleware ─────────────────────────────────────────────────────────
async function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.ccm_token
      || (req.headers.authorization?.startsWith('Bearer ')
          ? req.headers.authorization.slice(7)
          : null);

    if (!token) return res.status(401).json({ error: 'Unauthorized' });

    const payload = jwt.verify(token, JWT_SECRET);
    const user    = await User.findById(payload.sub).select('-password');
    if (!user) return res.status(401).json({ error: 'User not found' });

    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ─── Auth Endpoints ──────────────────────────────────────────────────────────

/**
 * POST /api/auth/signup
 * Body: { email, password, username? }
 */
app.post('/api/auth/signup', authLimiter, async (req, res, next) => {
  try {
    const { email, password, username } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });
    if (password.length < 8)  return res.status(400).json({ error: 'Password must be at least 8 characters.' });

    const exists = await User.findOne({ email: email.toLowerCase() });
    if (exists) return res.status(409).json({ error: 'Email already in use.' });

    const hash = await bcrypt.hash(password, 12);
    const user  = await User.create({ email: email.toLowerCase(), password: hash, username });

    const token = signToken(user._id);
    setAuthCookie(res, token);

    res.status(201).json({ message: 'Account created.', token, user: { id: user._id, email: user.email, username: user.username } });
  } catch (err) { next(err); }
});

/**
 * POST /api/auth/login
 * Body: { email, password }
 */
app.post('/api/auth/login', authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid credentials.' });

    const token = signToken(user._id);
    setAuthCookie(res, token);

    res.json({ message: 'Logged in.', token, user: { id: user._id, email: user.email, username: user.username } });
  } catch (err) { next(err); }
});

/**
 * POST /api/auth/logout
 */
app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('ccm_token');
  res.json({ message: 'Logged out.' });
});

// ─── Project Endpoints ────────────────────────────────────────────────────────

/**
 * GET /api/projects  — list current user's projects
 */
app.get('/api/projects', requireAuth, async (req, res, next) => {
  try {
    const projects = await Project.find({ owner: req.user._id }).sort({ createdAt: -1 });
    res.json({ projects });
  } catch (err) { next(err); }
});

/**
 * POST /api/projects  — create a new project
 * Body: { projectName }
 */
app.post('/api/projects', requireAuth, async (req, res, next) => {
  try {
    const { projectName } = req.body;
    if (!projectName) return res.status(400).json({ error: 'projectName is required.' });

    const projectId = `${projectName.toLowerCase().replace(/\s+/g, '-')}-${Date.now()}`;
    const project   = await Project.create({ owner: req.user._id, projectId, projectName });

    res.status(201).json({ project });
  } catch (err) { next(err); }
});

// ─── Visitor Tracking Endpoints ───────────────────────────────────────────────

/**
 * GET /track.js
 * Serves a tiny JS snippet for embedding in HTML pages.
 * Embed: <script src="https://your-server/track.js?pid=YOUR_PROJECT_ID"></script>
 */
app.get('/track.js', (req, res) => {
  const snippet = `
(function(){
  var pid = document.currentScript
    ? new URLSearchParams(document.currentScript.src.split('?')[1]).get('pid')
    : null;
  if (!pid) return;
  var data = {
    projectId: pid,
    page:      window.location.pathname,
    referrer:  document.referrer || ''
  };
  fetch('/api/track/html', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
    keepalive: true
  });
})();
  `.trim();

  res.setHeader('Content-Type', 'application/javascript');
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.send(snippet);
});

/**
 * POST /api/track/html   — called automatically by the JS snippet from a browser
 * Body: { projectId, page?, referrer? }
 * Identifier is derived from a cookie set by this endpoint (privacy-friendly, no raw IP stored).
 */
app.post('/api/track/html', trackLimiter, async (req, res, next) => {
  try {
    const { projectId, page = '/', referrer = '' } = req.body;
    if (!projectId) return res.status(400).json({ error: 'projectId is required.' });

    const project = await Project.findOne({ projectId, active: true });
    if (!project) return res.status(404).json({ error: 'Project not found.' });

    // Assign a persistent visitor cookie (no PII stored)
    let visitorId = req.cookies?.ccm_vid;
    if (!visitorId) {
      visitorId = `v-${Date.now()}-${Math.random().toString(36).slice(2)}`;
      res.cookie('ccm_vid', visitorId, {
        httpOnly: true,
        sameSite: 'none',
        secure:   true,
        maxAge:   365 * 24 * 60 * 60 * 1000
      });
    }

    const ua     = req.headers['user-agent'] || '';
    const ip     = req.ip;
    const city   = req.headers['x-city'] || req.headers['cf-ipcity'] || '';   // populated by CDN

    await Visit.create({
      project:    project._id,
      identifier: visitorId,
      ua, city, page, referrer,
      timestamp:  new Date()
    });

    res.json({ ok: true });
  } catch (err) { next(err); }
});

/**
 * POST /api/track/server  — called from a server-side application (authenticated via API key header)
 * Header: x-api-key: <projectId>   (simple auth; swap for a real API-key model in production)
 * Body: { identifier, page?, referrer?, city?, ua? }
 */
app.post('/api/track/server', trackLimiter, async (req, res, next) => {
  try {
    const projectId = req.headers['x-api-key'] || req.body.projectId;
    if (!projectId) return res.status(400).json({ error: 'projectId / x-api-key is required.' });

    const project = await Project.findOne({ projectId, active: true });
    if (!project) return res.status(404).json({ error: 'Project not found.' });

    const {
      identifier,
      page     = '/',
      referrer = '',
      city     = '',
      ua       = ''
    } = req.body;

    if (!identifier) return res.status(400).json({ error: 'identifier is required.' });

    await Visit.create({
      project: project._id,
      identifier,
      ua, city, page, referrer,
      timestamp: new Date()
    });

    res.json({ ok: true });
  } catch (err) { next(err); }
});

// ─── Analytics / Dashboard Endpoints ─────────────────────────────────────────

/**
 * GET /api/analytics/:projectId?range=7d|30d|90d
 * Returns aggregated stats for the dashboard.
 */
app.get('/api/analytics/:projectId', requireAuth, async (req, res, next) => {
  try {
    const project = await Project.findOne({ projectId: req.params.projectId, owner: req.user._id });
    if (!project) return res.status(404).json({ error: 'Project not found.' });

    const rangeMap = { '1d': 1, '7d': 7, '30d': 30, '90d': 90 };
    const days     = rangeMap[req.query.range] || 7;
    const since    = new Date(Date.now() - days * 24 * 60 * 60 * 1000);

    const [visits, uniqueVisitors, topPages, topCities, dailyVisits] = await Promise.all([
      // Total visits
      Visit.countDocuments({ project: project._id, timestamp: { $gte: since } }),

      // Unique visitors
      Visit.distinct('identifier', { project: project._id, timestamp: { $gte: since } })
        .then(ids => ids.length),

      // Top pages
      Visit.aggregate([
        { $match: { project: project._id, timestamp: { $gte: since } } },
        { $group: { _id: '$page', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ]),

      // Top cities
      Visit.aggregate([
        { $match: { project: project._id, timestamp: { $gte: since }, city: { $ne: '' } } },
        { $group: { _id: '$city', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ]),

      // Daily visit chart
      Visit.aggregate([
        { $match: { project: project._id, timestamp: { $gte: since } } },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m-%d', date: '$timestamp' } },
            visits:   { $sum: 1 },
            visitors: { $addToSet: '$identifier' }
          }
        },
        { $sort: { _id: 1 } },
        { $project: { date: '$_id', visits: 1, visitors: { $size: '$visitors' }, _id: 0 } }
      ])
    ]);

    // UA breakdown
    const uaRecords = await Visit.find(
      { project: project._id, timestamp: { $gte: since }, ua: { $ne: '' } },
      { ua: 1 }
    ).limit(2000);

    const browsers = {};
    const devices  = {};
    for (const r of uaRecords) {
      const parsed = new UAParser(r.ua).getResult();
      const b = parsed.browser?.name || 'Unknown';
      const d = parsed.device?.type  || 'desktop';
      browsers[b] = (browsers[b] || 0) + 1;
      devices[d]  = (devices[d]  || 0) + 1;
    }

    res.json({
      project: { id: project.projectId, name: project.projectName, active: project.active },
      range:   req.query.range || '7d',
      summary: { visits, uniqueVisitors, pages: topPages.length },
      dailyVisits,
      topPages,
      topCities,
      browsers: Object.entries(browsers).map(([name, count]) => ({ name, count })).sort((a,b) => b.count - a.count),
      devices:  Object.entries(devices).map(([name, count]) => ({ name, count })).sort((a,b) => b.count - a.count)
    });
  } catch (err) { next(err); }
});

// ─── Frontend Routes ──────────────────────────────────────────────────────────
app.get('/',          (_, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/dashboard', (_, res) => res.sendFile(path.join(__dirname, 'public', 'dashboard.html')));

// ─── Global Error Handler ─────────────────────────────────────────────────────
app.use((err, req, res, _next) => {
  console.error('[CCM Error]', err.message);
  const status = err.status || 500;
  res.status(status).json({ error: err.message || 'Internal server error.' });
});

// ─── Bootstrap ───────────────────────────────────────────────────────────────
mongoose.connect(MONGO_URI)
  .then(() => {
    console.log(`[CCM] MongoDB connected → ${MONGO_URI}`);
    app.listen(PORT, () => console.log(`[CCM] Server running on http://localhost:${PORT}`));
  })
  .catch(err => { console.error('[CCM] DB connection failed', err); process.exit(1); });

export default app;

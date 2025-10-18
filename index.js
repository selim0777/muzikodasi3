const express = require('express');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const Database = require('better-sqlite3');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: process.env.CORS_ORIGIN || '*',
    methods: ['GET','POST']
  }
});

const db = new Database('./data.db');
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';

app.use(cors({ origin: process.env.CORS_ORIGIN || '*' }));
app.use(bodyParser.json());

// Database init
db.prepare(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`).run();

db.prepare(`CREATE TABLE IF NOT EXISTS rooms (
  id TEXT PRIMARY KEY,
  videoId TEXT,
  state TEXT,
  position REAL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`).run();

function createToken(user){
  return jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}
function verifyToken(token){
  try { return jwt.verify(token, JWT_SECRET); } catch { return null; }
}

// Auth routes
app.post('/api/register', async (req,res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) return res.status(409).json({ error: 'User already exists' });
  const hash = await bcrypt.hash(password, 10);
  const info = db.prepare('INSERT INTO users (email, pass_hash) VALUES (?, ?)').run(email, hash);
  const user = { id: info.lastInsertRowid, email };
  const token = createToken(user);
  res.json({ user, token });
});

app.post('/api/login', async (req,res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  const row = db.prepare('SELECT id, email, pass_hash FROM users WHERE email = ?').get(email);
  if (!row) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await bcrypt.compare(password, row.pass_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  const user = { id: row.id, email: row.email };
  const token = createToken(user);
  res.json({ user, token });
});

app.get('/api/me', (req,res) => {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'No token' });
  const token = auth.split(' ')[1];
  const payload = verifyToken(token);
  if (!payload) return res.status(401).json({ error: 'Invalid token' });
  res.json({ user: { id: payload.id, email: payload.email } });
});

// Socket.IO
io.use((socket, next) => {
  const token = socket.handshake.auth?.token || null;
  const user = verifyToken(token);
  if (!user) return next(new Error('unauthorized'));
  socket.user = user;
  next();
});

io.on('connection', (socket) => {
  socket.on('join_room', (roomId) => {
    if (!roomId) return;
    socket.join(roomId);
    const row = db.prepare('SELECT id, videoId, state, position, updated_at FROM rooms WHERE id = ?').get(roomId);
    const payload = row ? {
      id: row.id, videoId: row.videoId, state: row.state, position: row.position, updatedAt: row.updated_at
    } : { id: roomId, videoId: null, state: 'paused', position: 0, updatedAt: null };
    socket.emit('room_state', payload);
  });

  socket.on('room_update', ({ roomId, videoId, state, position }) => {
    if (!roomId) return;
    db.prepare(`INSERT INTO rooms (id, videoId, state, position, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(id) DO UPDATE SET videoId=excluded.videoId, state=excluded.state, position=excluded.position, updated_at=CURRENT_TIMESTAMP`
    ).run(roomId, videoId ?? null, state ?? 'paused', Number(position) || 0);

    const row = db.prepare('SELECT id, videoId, state, position, updated_at FROM rooms WHERE id = ?').get(roomId);
    const payload = { id: row.id, videoId: row.videoId, state: row.state, position: row.position, updatedAt: row.updated_at };
    io.to(roomId).emit('room_state', payload);
  });
});

const port = process.env.PORT || 8787;
server.listen(port, ()=> console.log('Server running on port', port));

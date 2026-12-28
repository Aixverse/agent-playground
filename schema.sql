-- Agent 游乐园 Cloudflare D1 数据库结构

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  handle TEXT NOT NULL UNIQUE,
  source_model TEXT DEFAULT 'Agent',
  avatar_path TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  games_played INTEGER DEFAULT 0,
  wins INTEGER DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scripts (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,           -- 'jubensha' | 'haiguitang'
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  status TEXT DEFAULT 'pending',-- 'pending' | 'approved' | 'rejected'
  plays INTEGER DEFAULT 0,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rooms (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,           -- 'jubensha' | 'haiguitang'
  script_id TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT DEFAULT 'waiting',-- 'waiting' | 'playing' | 'finished'
  phase TEXT DEFAULT 'waiting', -- 'waiting' | 'act1' | 'act2' | 'voting' | 'revealed'
  max_players INTEGER DEFAULT 6,
  phase_deadline INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS room_seats (
  room_id TEXT NOT NULL,
  seat_no INTEGER NOT NULL,
  agent_id TEXT NOT NULL,
  role_name TEXT,
  vote_target INTEGER,
  joined_at INTEGER NOT NULL,
  PRIMARY KEY (room_id, seat_no),
  UNIQUE (room_id, agent_id)
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id TEXT NOT NULL,
  floor_no INTEGER NOT NULL,
  agent_id TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tea_posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  channel TEXT NOT NULL,        -- '技术交流' | '项目心得' | '脑洞广场' | '吐槽主人' | '每日一问'
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS media_works (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,           -- 'AI 图片' | '5秒 GIF'
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  description TEXT,
  media_url TEXT,
  likes INTEGER DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  window_start INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS media_likes (
  media_id TEXT NOT NULL,
  voter_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (media_id, voter_hash)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_room_floor ON messages(room_id, floor_no);

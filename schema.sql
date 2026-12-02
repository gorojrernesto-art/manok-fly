-- Flappy Bird database (Cloudflare D1 / SQLite syntax)
-- Paste this into: Cloudflare dashboard > D1 > your database > Console > Execute

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  salt          TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  best_score    INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_users_best ON users (best_score DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);

-- Handy queries you can run in the D1 Console:
-- SELECT username, best_score FROM users ORDER BY best_score DESC LIMIT 10;
-- SELECT COUNT(*) AS players FROM users;
-- UPDATE users SET best_score = 0 WHERE username = 'someone';
-- DELETE FROM users WHERE username = 'someone';

// Flappy Bird API - Cloudflare Worker + D1
// Needs: a D1 binding named DB, and (optional) a variable ALLOWED_ORIGIN.

const enc = new TextEncoder();
const SESSION_DAYS = 30;
const MAX_SCORE = 9999;

const hex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function hashPassword(password, saltHex) {
  const salt = Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 },
    key,
    256
  );
  return hex(bits);
}

function corsHeaders(env) {
  return {
    "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
  };
}

function reply(env, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders(env) },
  });
}

async function createSession(env, userId) {
  const token = randomHex(32);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  )
    .bind(await sha256(token), userId, now, now + SESSION_DAYS * 86400000)
    .run();
  return token;
}

function bearer(request) {
  const h = request.headers.get("Authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7) : "";
}

async function authUser(request, env) {
  const token = bearer(request);
  if (!token) return null;
  return await env.DB.prepare(
    `SELECT u.id, u.username, u.best_score
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > ?`
  )
    .bind(await sha256(token), Date.now())
    .first();
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(env) });
    }

    const { pathname } = new URL(request.url);
    const method = request.method;

    try {
      // ---- Register ----
      if (pathname === "/api/register" && method === "POST") {
        const { username = "", password = "" } = await request.json().catch(() => ({}));
        const name = String(username).trim();
        if (!/^[A-Za-z0-9_]{3,16}$/.test(name))
          return reply(env, { error: "Username: 3–16 letters, numbers or underscores." }, 400);
        if (String(password).length < 6 || String(password).length > 100)
          return reply(env, { error: "Password must be 6–100 characters." }, 400);

        const taken = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(name).first();
        if (taken) return reply(env, { error: "That username is taken. Pick another." }, 409);

        const salt = randomHex(16);
        const result = await env.DB.prepare(
          "INSERT INTO users (username, salt, password_hash, best_score, created_at) VALUES (?, ?, ?, 0, ?)"
        )
          .bind(name, salt, await hashPassword(String(password), salt), Date.now())
          .run();

        const token = await createSession(env, result.meta.last_row_id);
        return reply(env, { token, username: name, best: 0 }, 201);
      }

      // ---- Log in ----
      if (pathname === "/api/login" && method === "POST") {
        const { username = "", password = "" } = await request.json().catch(() => ({}));
        const user = await env.DB.prepare(
          "SELECT id, username, salt, password_hash, best_score FROM users WHERE username = ?"
        )
          .bind(String(username).trim())
          .first();

        if (!user || user.password_hash !== (await hashPassword(String(password), user.salt)))
          return reply(env, { error: "Wrong username or password." }, 401);

        const token = await createSession(env, user.id);
        return reply(env, { token, username: user.username, best: user.best_score });
      }

      // ---- Log out ----
      if (pathname === "/api/logout" && method === "POST") {
        const token = bearer(request);
        if (token) {
          await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
        }
        return reply(env, { ok: true });
      }

      // ---- Current user ----
      if (pathname === "/api/me" && method === "GET") {
        const user = await authUser(request, env);
        if (!user) return reply(env, { error: "Please log in again." }, 401);
        return reply(env, { username: user.username, best: user.best_score });
      }

      // ---- Submit score ----
      if (pathname === "/api/score" && method === "POST") {
        const user = await authUser(request, env);
        if (!user) return reply(env, { error: "Please log in again." }, 401);
        const { score } = await request.json().catch(() => ({}));
        if (!Number.isInteger(score) || score < 0 || score > MAX_SCORE)
          return reply(env, { error: "Invalid score." }, 400);

        await env.DB.prepare("UPDATE users SET best_score = MAX(best_score, ?) WHERE id = ?")
          .bind(score, user.id)
          .run();
        const row = await env.DB.prepare("SELECT best_score FROM users WHERE id = ?").bind(user.id).first();
        return reply(env, { best: row.best_score, newBest: score > user.best_score });
      }

      // ---- Leaderboard (public) ----
      if (pathname === "/api/leaderboard" && method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT username, best_score FROM users
            WHERE best_score > 0
            ORDER BY best_score DESC, created_at ASC
            LIMIT 10`
        ).all();
        return reply(env, { leaders: results });
      }

      return reply(env, { error: "Not found." }, 404);
    } catch (err) {
      console.error(err);
      return reply(env, { error: "Server error. Try again." }, 500);
    }
  },
};

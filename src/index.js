
const encoder = new TextEncoder();
const SESSION_DURATION = 7 * 24 * 60 * 60;
const RATE_WINDOW = 15 * 60;

const ROLES = [
  "Founder", "Co-Founder", "Admin", "Moderatore",
  "Responsabile Operativo", "Caposquadra", "Veterano",
  "Elite", "Membro", "Recluta", "Aspirante"
];

const PERMISSIONS = [
  "applications.manage",
  "members.manage",
  "games.manage",
  "news.manage",
  "events.manage",
  "staff.manage"
];

const MEMBER_ROLES = [
  "Founder", "Co-Founder", "Admin", "Moderatore",
  "Responsabile Operativo", "Caposquadra", "Veterano",
  "Elite", "Membro", "Recluta"
];

const GAME_CATEGORIES = [
  "Giochi principali",
  "Altri giochi",
  "Nuove uscite"
];

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store", ...headers }
  });
}

function toHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 100000;
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits({
    name: "PBKDF2", salt, iterations, hash: "SHA-256"
  }, key, 256);
  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(derived)}`;
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 100000) return false;
    if (!/^[a-f0-9]{32}$/i.test(parts[2]) || !/^[a-f0-9]{64}$/i.test(parts[3])) return false;

    const salt = new Uint8Array(parts[2].match(/.{2}/g).map(x => parseInt(x, 16)));
    const key = await crypto.subtle.importKey(
      "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]
    );
    const derived = await crypto.subtle.deriveBits({
      name: "PBKDF2", salt, iterations, hash: "SHA-256"
    }, key, 256);
    return safeEqual(toHex(derived), parts[3]);
  } catch {
    return false;
  }
}

async function sha256(value) {
  return toHex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) {
      return part.slice(index + 1).trim();
    }
  }
  return null;
}

function sessionCookie(token) {
  return `ipugliesi_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`;
}

function clearSessionCookie() {
  return "ipugliesi_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");
  return Boolean(origin && origin === new URL(request.url).origin);
}

function isSuperAdmin(account) {
  return Boolean(
    account &&
    account.username.toLowerCase() === "superadmin" &&
    account.role === "SuperAdmin"
  );
}

function publicAccount(account) {
  return {
    id: account.id,
    username: account.username,
    email: account.email,
    role: account.username.toLowerCase() === "superadmin"
      ? "SuperAdmin" : account.role,
    status: account.status
  };
}

async function createSession(accountId, env) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256(token);
  const now = Math.floor(Date.now() / 1000);

  await env.DB.prepare(
    "DELETE FROM admin_sessions WHERE expires_at <= ?"
  ).bind(now).run();

  await env.DB.prepare(`
    INSERT INTO admin_sessions (admin_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).bind(accountId, tokenHash, now + SESSION_DURATION).run();

  return token;
}

async function getAccount(request, env) {
  const token = getCookie(request, "ipugliesi_session");
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  const tokenHash = await sha256(token);
  const now = Math.floor(Date.now() / 1000);

  return env.DB.prepare(`
    SELECT a.id, a.username, a.email, a.role, a.status
    FROM admin_sessions s
    INNER JOIN accounts a ON a.id = s.admin_id
    WHERE s.token_hash = ? AND s.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, now).first();
}

async function requireAccount(request, env) {
  const account = await getAccount(request, env);
  if (!account || account.status !== "active") return null;
  return account;
}

async function hasPermission(account, permission, env) {
  if (isSuperAdmin(account)) return true;
  if (!PERMISSIONS.includes(permission)) return false;

  const result = await env.DB.prepare(`
    SELECT id FROM staff_permissions
    WHERE account_id = ? AND permission = ?
    LIMIT 1
  `).bind(account.id, permission).first();

  return Boolean(result);
}

async function requirePermission(request, env, permission) {
  const account = await requireAccount(request, env);

  if (!account) {
    return { error: json({ ok: false, error: "Accesso richiesto." }, 401) };
  }

  if (!(await hasPermission(account, permission, env))) {
    return { error: json({ ok: false, error: "Permessi insufficienti." }, 403) };
  }

  return { account };
}

async function readBody(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" && !Array.isArray(body) ? body : null;
  } catch {
    return null;
  }
}

function cleanText(value, maxLength, required = false) {
  if (typeof value !== "string") return required ? null : "";
  const result = value.trim();
  if (result.length > maxLength || (required && !result)) return null;
  return result;
}

function cleanFlag(value, defaultValue = 1) {
  if (value === undefined) return defaultValue;
  if ([1, true].includes(value)) return 1;
  if ([0, false].includes(value)) return 0;
  return null;
}

async function rateLimit(request, env, action, maxAttempts) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = await sha256(`${action}:${ip}`);
  const now = Math.floor(Date.now() / 1000);

  await env.DB.prepare(`
    INSERT INTO rate_limits (rate_key, attempts, window_start)
    VALUES (?, 1, ?)
    ON CONFLICT(rate_key) DO UPDATE SET
      attempts = CASE
        WHEN rate_limits.window_start + ? <= excluded.window_start THEN 1
        ELSE rate_limits.attempts + 1
      END,
      window_start = CASE
        WHEN rate_limits.window_start + ? <= excluded.window_start THEN excluded.window_start
        ELSE rate_limits.window_start
      END,
      updated_at = CURRENT_TIMESTAMP
  `).bind(key, now, RATE_WINDOW, RATE_WINDOW).run();

  const row = await env.DB.prepare(
    "SELECT attempts FROM rate_limits WHERE rate_key = ?"
  ).bind(key).first();

  return Number(row?.attempts || 0) <= maxAttempts;
}

// CREAZIONE CANDIDATURA
async function createApplication(account, body, env) {
  const nickname = cleanText(body.nickname, 40, true);
  const discord = cleanText(body.discord || "", 80);
  const games = cleanText(body.games || "", 500);
  const message = cleanText(body.message || "", 2000);

  if (!nickname || discord === null || games === null || message === null) {
    return json({ ok: false, error: "Controlla i campi inseriti." }, 400);
  }

  const pending = await env.DB.prepare(`
    SELECT aa.application_id
    FROM application_accounts aa
    INNER JOIN applications a ON a.id = aa.application_id
    WHERE aa.account_id = ? AND a.status = 'In attesa'
    LIMIT 1
  `).bind(account.id).first();

  if (pending) {
    return json({ ok: false, error: "Hai già una candidatura in attesa." }, 409);
  }

  const result = await env.DB.prepare(`
    INSERT INTO applications (nickname, discord, games, message, status, rejection_reason)
    VALUES (?, ?, ?, ?, 'In attesa', '')
  `).bind(nickname, discord, games, message).run();

  const applicationId = result.meta.last_row_id;

  await env.DB.prepare(`
    INSERT INTO application_accounts (application_id, account_id)
    VALUES (?, ?)
  `).bind(applicationId, account.id).run();

  return json({ ok: true, message: "Candidatura inviata.", id: applicationId }, 201);
}

// APPROVAZIONE E RIFIUTO CANDIDATURE
async function updateApplicationStatus(id, status, env, rejectionReason = "") {
  const application = await env.DB.prepare(
    "SELECT * FROM applications WHERE id = ?"
  ).bind(id).first();

  if (!application) {
    return json({ ok: false, error: "Candidatura non trovata." }, 404);
  }

  if (!["In attesa", "Approvata", "Rifiutata"].includes(status)) {
    return json({ ok: false, error: "Stato non valido." }, 400);
  }

  const reason = cleanText(rejectionReason, 2000);

  if (reason === null) {
    return json({ ok: false, error: "Motivo non valido." }, 400);
  }

  if (status === "Rifiutata" && !reason) {
    return json({ ok: false, error: "Inserisci il motivo del rifiuto." }, 400);
  }

  if (status === "Approvata") {
    const link = await env.DB.prepare(`
      SELECT account_id FROM application_accounts
      WHERE application_id = ?
    `).bind(id).first();

    if (link?.account_id) {
      const existing = await env.DB.prepare(
        "SELECT id FROM members WHERE account_id = ?"
      ).bind(link.account_id).first();

      if (!existing) {
        await env.DB.prepare(`
          INSERT INTO members (
            nickname, role, games, join_date, account_id, is_public
          )
          VALUES (?, 'Recluta', ?, date('now'), ?, 1)
        `).bind(
          application.nickname,
          application.games || "",
          link.account_id
        ).run();
      } else {
        await env.DB.prepare(`
          UPDATE members
          SET is_public = 1, role = 'Recluta'
          WHERE account_id = ?
        `).bind(link.account_id).run();
      }

      await env.DB.prepare(`
        UPDATE accounts SET role = 'Recluta'
        WHERE id = ? AND role = 'Aspirante'
      `).bind(link.account_id).run();
    }
  }

  await env.DB.prepare(`
    UPDATE applications
    SET status = ?, rejection_reason = ?
    WHERE id = ?
  `).bind(status, status === "Rifiutata" ? reason : "", id).run();

  return json({ ok: true, message: "Candidatura aggiornata." });
}

const collections = {
  members: {
    table: "members",
    permission: "members.manage",
    fields: ["nickname", "role", "photo", "games", "join_date"],
    required: ["nickname"],
    max: { nickname: 40, role: 40, photo: 1000, games: 500, join_date: 40 }
  },

  games: {
    table: "games",
    permission: "games.manage",
    fields: [
      "name",
      "category",
      "logo",
      "cover",
      "description",
      "developer",
      "platforms",
      "genre",
      "release_date",
      "website_url",
      "steam_url",
      "extra_info",
      "status"
    ],
    required: ["name"],
    max: {
      name: 80,
      category: 40,
      logo: 1000,
      cover: 1000,
      description: 5000,
      developer: 120,
      platforms: 300,
      genre: 120,
      release_date: 40,
      website_url: 1000,
      steam_url: 1000,
      extra_info: 5000,
      status: 30
    }
  },

  news: {
    table: "news",
    permission: "news.manage",
    fields: ["title", "content", "image"],
    required: ["title", "content"],
    max: { title: 160, content: 10000, image: 1000 }
  },

  events: {
    table: "events",
    permission: "events.manage",
    fields: ["title", "description", "event_date"],
    required: ["title"],
    max: { title: 160, description: 3000, event_date: 80 }
  }
};

function validateCollectionBody(config, body, partial = false) {
  const values = {};

  for (const field of config.fields) {
    if (partial && !Object.prototype.hasOwnProperty.call(body, field)) continue;

    const value = cleanText(
      body[field] ?? "",
      config.max[field],
      config.required.includes(field) && !partial
    );

    if (value === null) return null;
    values[field] = value;
  }

  if (partial && Object.keys(values).length === 0) return null;
  return values;
}

// GESTIONE GENERICA DELLE COLLEZIONI
async function collectionRequest(request, env, account, name, id) {
  const config = collections[name];
  const method = request.method;

  if (method === "GET") {
    const canManage = Boolean(
      account &&
      account.status === "active" &&
      await hasPermission(account, config.permission, env)
    );

    if (id) {
      let row;

      if (name === "games" && !canManage) {
        row = await env.DB.prepare(
          "SELECT * FROM games WHERE id = ? AND is_public = 1"
        ).bind(id).first();
      } else if (name === "games" && canManage) {
        row = await env.DB.prepare(
          "SELECT * FROM games WHERE id = ?"
        ).bind(id).first();
      } else {
        row = await env.DB.prepare(
          `SELECT * FROM ${config.table} WHERE id = ?`
        ).bind(id).first();
      }

      return row
        ? json({ ok: true, item: row })
        : json({ ok: false, error: "Elemento non trovato." }, 404);
    }

    let result;

    if (name === "games" && !canManage) {
      result = await env.DB.prepare(`
        SELECT * FROM games
        WHERE is_public = 1
        ORDER BY id DESC
      `).all();
    } else {
      result = await env.DB.prepare(
        `SELECT * FROM ${config.table} ORDER BY id DESC`
      ).all();
    }

    return json({ ok: true, items: result.results || [] });
  }

  if (!validOrigin(request)) {
    return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
  }

  if (!(await hasPermission(account, config.permission, env))) {
    return json({ ok: false, error: "Permessi insufficienti." }, 403);
  }

  // CREAZIONE ELEMENTO
  if (method === "POST") {
    const body = await readBody(request);
    if (!body) return json({ ok: false, error: "Dati non validi." }, 400);

    const values = validateCollectionBody(config, body);

    if (!values) {
      return json({ ok: false, error: "Controlla i campi obbligatori." }, 400);
    }

    if (name === "members") {
      const flag = cleanFlag(body.is_public, 0);

      if (flag === null) {
        return json({ ok: false, error: "Visibilità non valida." }, 400);
      }

      values.is_public = flag;
    }

    if (name === "games") {
      if (!values.category) values.category = "Altri giochi";

      if (!GAME_CATEGORIES.includes(values.category)) {
        return json({ ok: false, error: "Categoria gioco non valida." }, 400);
      }

      const flag = cleanFlag(body.is_public, 1);

      if (flag === null) {
        return json({ ok: false, error: "Visibilità non valida." }, 400);
      }

      values.is_public = flag;
    }

    const fields = Object.keys(values);
    const placeholders = fields.map(() => "?").join(", ");

    const result = await env.DB.prepare(
      `INSERT INTO ${config.table} (${fields.join(", ")}) VALUES (${placeholders})`
    ).bind(...fields.map(field => values[field])).run();

    return json({ ok: true, id: result.meta.last_row_id }, 201);
  }

  // MODIFICA ELEMENTO
  if (method === "PATCH" && id) {
    const body = await readBody(request);
    if (!body) return json({ ok: false, error: "Dati non validi." }, 400);

    let values = validateCollectionBody(config, body, true);

    if (name === "members" &&
        Object.prototype.hasOwnProperty.call(body, "is_public")) {
      const flag = cleanFlag(body.is_public);

      if (flag === null) {
        return json({ ok: false, error: "Visibilità non valida." }, 400);
      }

      if (!values) values = {};
      values.is_public = flag;
    }

    if (name === "games") {
      if (Object.prototype.hasOwnProperty.call(body, "category")) {
        if (!GAME_CATEGORIES.includes(values?.category)) {
          return json({ ok: false, error: "Categoria gioco non valida." }, 400);
        }
      }

      if (Object.prototype.hasOwnProperty.call(body, "is_public")) {
        const flag = cleanFlag(body.is_public);

        if (flag === null) {
          return json({ ok: false, error: "Visibilità non valida." }, 400);
        }

        if (!values) values = {};
        values.is_public = flag;
      }
    }

    if (!values || Object.keys(values).length === 0) {
      return json({ ok: false, error: "Nessun campo valido." }, 400);
    }

    const fields = Object.keys(values);
    const assignments = fields.map(field => `${field} = ?`).join(", ");

    const result = await env.DB.prepare(
      `UPDATE ${config.table} SET ${assignments} WHERE id = ?`
    ).bind(...fields.map(field => values[field]), id).run();

    if (!result.meta.changes) {
      return json({ ok: false, error: "Elemento non trovato." }, 404);
    }

    return json({ ok: true, message: "Elemento aggiornato." });
  }

  // ELIMINAZIONE ELEMENTO
  if (method === "DELETE" && id) {
    const result = await env.DB.prepare(
      `DELETE FROM ${config.table} WHERE id = ?`
    ).bind(id).run();

    if (!result.meta.changes) {
      return json({ ok: false, error: "Elemento non trovato." }, 404);
    }

    return json({ ok: true, message: "Elemento eliminato." });
  }

  return json({ ok: false, error: "Metodo non supportato." }, 405);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {
      // HEALTH CHECK
      if (path === "/api/health" && method === "GET") {
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).all();

        return json({
          ok: true,
          project: "iPugliesi",
          database: "connected",
          tables: (result.results || []).map(row => row.name)
        });
      }

      // REGISTRAZIONE
      if (path === "/api/register" && method === "POST") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        if (!(await rateLimit(request, env, "register", 5))) {
          return json({ ok: false, error: "Troppi tentativi. Riprova tra 15 minuti." }, 429);
        }

        const body = await readBody(request);
        if (!body) return json({ ok: false, error: "Dati non validi." }, 400);

        const username = cleanText(body.username, 24, true);
        const email = cleanText(body.email, 254, true)?.toLowerCase();
        const password = typeof body.password === "string" ? body.password : "";

        if (!username || !/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) {
          return json({ ok: false, error: "Username non valido." }, 400);
        }

        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return json({ ok: false, error: "Email non valida." }, 400);
        }

        if (password.length < 8 || password.length > 128) {
          return json({ ok: false, error: "La password deve avere tra 8 e 128 caratteri." }, 400);
        }

        const existing = await env.DB.prepare(`
          SELECT id FROM accounts
          WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE
          LIMIT 1
        `).bind(username, email).first();

        if (existing) {
          return json({ ok: false, error: "Username o email già registrati." }, 409);
        }

        const passwordHash = await hashPassword(password);
        const result = await env.DB.prepare(`
          INSERT INTO accounts (username, email, password_hash, role, status)
          VALUES (?, ?, ?, 'Aspirante', 'active')
        `).bind(username, email, passwordHash).run();

        const token = await createSession(result.meta.last_row_id, env);

        const account = await env.DB.prepare(`
          SELECT id, username, email, role, status FROM accounts WHERE id = ?
        `).bind(result.meta.last_row_id).first();

        return json({
          ok: true,
          message: "Account creato.",
          account: publicAccount(account)
        }, 201, { "Set-Cookie": sessionCookie(token) });
      }

      // LOGIN
      if (path === "/api/login" && method === "POST") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        if (!(await rateLimit(request, env, "login", 10))) {
          return json({ ok: false, error: "Troppi tentativi. Riprova tra 15 minuti." }, 429);
        }

        const body = await readBody(request);
        if (!body) return json({ ok: false, error: "Dati non validi." }, 400);

        const identifier = cleanText(body.username, 254, true);
        const password = typeof body.password === "string" ? body.password : "";

        if (!identifier || !password || password.length > 128) {
          return json({ ok: false, error: "Username, email o password non validi." }, 400);
        }

        const account = await env.DB.prepare(`
          SELECT id, username, email, password_hash, role, status
          FROM accounts
          WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE
          LIMIT 1
        `).bind(identifier, identifier.toLowerCase()).first();

        if (!account || account.status !== "active" ||
            !(await verifyPassword(password, account.password_hash))) {
          return json({ ok: false, error: "Credenziali non corrette." }, 401);
        }

        const token = await createSession(account.id, env);

        return json({
          ok: true,
          message: "Accesso effettuato.",
          account: publicAccount(account)
        }, 200, { "Set-Cookie": sessionCookie(token) });
      }

      // ACCOUNT CORRENTE
      if (path === "/api/me" && method === "GET") {
        const account = await requireAccount(request, env);
        if (!account) return json({ ok: false, authenticated: false }, 401);

        const result = await env.DB.prepare(`
          SELECT permission FROM staff_permissions WHERE account_id = ?
        `).bind(account.id).all();

        return json({
          ok: true,
          authenticated: true,
          account: publicAccount(account),
          permissions: isSuperAdmin(account)
            ? PERMISSIONS : (result.results || []).map(row => row.permission)
        });
      }

      // LOGOUT
      if (path === "/api/logout" && method === "POST") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const token = getCookie(request, "ipugliesi_session");

        if (token && /^[a-f0-9]{64}$/.test(token)) {
          await env.DB.prepare(
            "DELETE FROM admin_sessions WHERE token_hash = ?"
          ).bind(await sha256(token)).run();
        }

        return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
      }

      // AREA RISERVATA MEMBRI
      if (path === "/members-area.html" && method === "GET") {
        const account = await requireAccount(request, env);

        if (!account) {
          return Response.redirect(new URL("/login.html", url), 302);
        }

        if (!isSuperAdmin(account) && !MEMBER_ROLES.includes(account.role)) {
          return Response.redirect(new URL("/recruitment.html", url), 302);
        }
      }

      // DASHBOARD PERSONALE
      if (path === "/dashboard.html" && method === "GET") {
        const account = await requireAccount(request, env);

        if (!account) {
          return Response.redirect(new URL("/login.html", url), 302);
        }

        if (account.role === "Aspirante" && !isSuperAdmin(account)) {
          return Response.redirect(new URL("/recruitment.html", url), 302);
        }
      }

      // PAGINA SUPERADMIN
      if (path === "/admin.html" && method === "GET") {
        const account = await requireAccount(request, env);

        if (!account) {
          return Response.redirect(new URL("/login.html", url), 302);
        }

        if (!isSuperAdmin(account)) {
          return new Response("Accesso non autorizzato.", { status: 403 });
        }
      }

      // PAGINA STAFF
      if (path === "/staff.html" && method === "GET") {
        const account = await requireAccount(request, env);

        if (!account) {
          return Response.redirect(new URL("/login.html", url), 302);
        }

        const permissions = await env.DB.prepare(
          "SELECT permission FROM staff_permissions WHERE account_id = ?"
        ).bind(account.id).all();

        if (!isSuperAdmin(account) && !(permissions.results || []).length) {
          return new Response("Accesso non autorizzato.", { status: 403 });
        }
      }

      // INVIO CANDIDATURA
      if (path === "/api/applications" && method === "POST") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const account = await requireAccount(request, env);
        if (!account) {
          return json({ ok: false, error: "Accesso richiesto." }, 401);
        }

        const body = await readBody(request);
        if (!body) return json({ ok: false, error: "Dati non validi." }, 400);

        return createApplication(account, body, env);
      }

      // CANDIDATURE PERSONALI
      if (path === "/api/my-applications" && method === "GET") {
        const account = await requireAccount(request, env);
        if (!account) {
          return json({ ok: false, error: "Accesso richiesto." }, 401);
        }

        const result = await env.DB.prepare(`
          SELECT
            a.id,
            a.nickname,
            a.discord,
            a.games,
            a.message,
            a.status,
            a.rejection_reason,
            a.created_at
          FROM applications a
          INNER JOIN application_accounts aa ON aa.application_id = a.id
          WHERE aa.account_id = ?
          ORDER BY a.id DESC
        `).bind(account.id).all();

        return json({ ok: true, applications: result.results || [] });
      }

      // GESTIONE CANDIDATURE STAFF
      if (path === "/api/staff/applications" && method === "GET") {
        const access = await requirePermission(request, env, "applications.manage");
        if (access.error) return access.error;

        const result = await env.DB.prepare(`
          SELECT a.*, aa.account_id
          FROM applications a
          LEFT JOIN application_accounts aa ON aa.application_id = a.id
          ORDER BY a.id DESC
        `).all();

        return json({ ok: true, applications: result.results || [] });
      }

      // MODIFICA STATO CANDIDATURA
      const applicationMatch = path.match(/^\/api\/staff\/applications\/(\d+)$/);

      if (applicationMatch && method === "PATCH") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const access = await requirePermission(request, env, "applications.manage");
        if (access.error) return access.error;

        const body = await readBody(request);
        if (!body) return json({ ok: false, error: "Dati non validi." }, 400);

        return updateApplicationStatus(
          Number(applicationMatch[1]),
          body.status,
          env,
          body.rejectionReason ?? body.rejection_reason ?? ""
        );
      }

      // VITA DEL CLAN: LETTURA COMUNICAZIONI
      if (path === "/api/member-announcements" && method === "GET") {
        const account = await requireAccount(request, env);

        if (!account) {
          return json({ ok: false, error: "Accesso richiesto." }, 401);
        }

        if (!isSuperAdmin(account) && !MEMBER_ROLES.includes(account.role)) {
          return json({ ok: false, error: "Accesso riservato ai membri." }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT
            m.id,
            m.title,
            m.content,
            m.created_at,
            a.username AS author
          FROM member_announcements m
          LEFT JOIN accounts a ON a.id = m.created_by
          ORDER BY m.id DESC
        `).all();

        return json({
          ok: true,
          announcements: result.results || []
        });
      }

      // VITA DEL CLAN: PUBBLICAZIONE COMUNICAZIONE
      if (path === "/api/member-announcements" && method === "POST") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const access = await requirePermission(request, env, "news.manage");
        if (access.error) return access.error;

        const body = await readBody(request);
        if (!body) {
          return json({ ok: false, error: "Dati non validi." }, 400);
        }

        const title = cleanText(body.title, 160, true);
        const content = cleanText(body.content, 10000, true);

        if (!title || !content) {
          return json({
            ok: false,
            error: "Inserisci titolo e contenuto."
          }, 400);
        }

        const result = await env.DB.prepare(`
          INSERT INTO member_announcements (title, content, created_by)
          VALUES (?, ?, ?)
        `).bind(title, content, access.account.id).run();

        return json({
          ok: true,
          message: "Comunicazione pubblicata.",
          id: result.meta.last_row_id
        }, 201);
      }

      // VITA DEL CLAN: ELIMINAZIONE COMUNICAZIONE
      const announcementMatch = path.match(
        /^\/api\/member-announcements\/(\d+)$/
      );

      if (announcementMatch && method === "DELETE") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const access = await requirePermission(request, env, "news.manage");
        if (access.error) return access.error;

        const id = Number(announcementMatch[1]);

        const result = await env.DB.prepare(`
          DELETE FROM member_announcements WHERE id = ?
        `).bind(id).run();

        if (!result.meta.changes) {
          return json({
            ok: false,
            error: "Comunicazione non trovata."
          }, 404);
        }

        return json({
          ok: true,
          message: "Comunicazione eliminata."
        });
      }

      // PERMESSI SUPERADMIN
      if (path === "/api/admin/permissions" && method === "GET") {
        const account = await requireAccount(request, env);
        if (!account || !isSuperAdmin(account)) {
          return json({ ok: false, error: "Accesso negato." }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT sp.*, a.username
          FROM staff_permissions sp
          INNER JOIN accounts a ON a.id = sp.account_id
          ORDER BY a.username, sp.permission
        `).all();

        return json({
          ok: true,
          permissions: result.results || [],
          available: PERMISSIONS
        });
      }

      const permissionMatch = path.match(/^\/api\/admin\/accounts\/(\d+)\/permissions$/);

      if (permissionMatch && (method === "PUT" || method === "GET")) {
        const account = await requireAccount(request, env);

        if (!account || !isSuperAdmin(account)) {
          return json({ ok: false, error: "Accesso negato." }, 403);
        }

        const targetId = Number(permissionMatch[1]);

        if (!Number.isSafeInteger(targetId)) {
          return json({ ok: false, error: "ID non valido." }, 400);
        }

        if (method === "GET") {
          const result = await env.DB.prepare(
            "SELECT permission FROM staff_permissions WHERE account_id = ?"
          ).bind(targetId).all();

          return json({
            ok: true,
            permissions: (result.results || []).map(row => row.permission)
          });
        }

        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const body = await readBody(request);

        if (!body || !Array.isArray(body.permissions) ||
            body.permissions.some(p => !PERMISSIONS.includes(p))) {
          return json({ ok: false, error: "Permessi non validi." }, 400);
        }

        const target = await env.DB.prepare(
          "SELECT id, username, role FROM accounts WHERE id = ?"
        ).bind(targetId).first();

        if (!target) {
          return json({ ok: false, error: "Account non trovato." }, 404);
        }

        if (isSuperAdmin(target)) {
          return json({ ok: false, error: "Account protetto." }, 403);
        }

        await env.DB.prepare(
          "DELETE FROM staff_permissions WHERE account_id = ?"
        ).bind(targetId).run();

        for (const permission of [...new Set(body.permissions)]) {
          await env.DB.prepare(`
            INSERT INTO staff_permissions (account_id, permission, granted_by)
            VALUES (?, ?, ?)
          `).bind(targetId, permission, account.id).run();
        }

        return json({ ok: true, message: "Permessi aggiornati." });
      }

      // ELENCO ACCOUNT SUPERADMIN
      if (path === "/api/admin/accounts" && method === "GET") {
        const account = await requireAccount(request, env);

        if (!account || !isSuperAdmin(account)) {
          return json({ ok: false, error: "Accesso negato." }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT id, username, email, role, status, created_at
          FROM accounts ORDER BY id ASC
        `).all();

        return json({ ok: true, accounts: result.results || [] });
      }

      // MODIFICA ACCOUNT SUPERADMIN
      const accountMatch = path.match(/^\/api\/admin\/accounts\/(\d+)$/);

      if (accountMatch && method === "PATCH") {
        if (!validOrigin(request)) {
          return json({ ok: false, error: "Richiesta non autorizzata." }, 403);
        }

        const account = await requireAccount(request, env);

        if (!account || !isSuperAdmin(account)) {
          return json({ ok: false, error: "Accesso negato." }, 403);
        }

        const targetId = Number(accountMatch[1]);
        const body = await readBody(request);

        if (!body || !ROLES.includes(body.role) ||
            !["active", "suspended"].includes(body.status)) {
          return json({ ok: false, error: "Ruolo o stato non valido." }, 400);
        }

        const target = await env.DB.prepare(
          "SELECT id, username, role FROM accounts WHERE id = ?"
        ).bind(targetId).first();

        if (!target) {
          return json({ ok: false, error: "Account non trovato." }, 404);
        }

        if (isSuperAdmin(target) || target.id === account.id) {
          return json({ ok: false, error: "Account protetto." }, 403);
        }

        await env.DB.prepare(`
          UPDATE accounts SET role = ?, status = ? WHERE id = ?
        `).bind(body.role, body.status, targetId).run();

        if (body.status === "suspended") {
          await env.DB.prepare(
            "DELETE FROM admin_sessions WHERE admin_id = ?"
          ).bind(targetId).run();
        }

        return json({ ok: true, message: "Account aggiornato." });
      }

      // ELENCO PUBBLICO DEI MEMBRI
      // Evita duplicati confrontando anche il nickname con l'username.
      if (path === "/api/public-members" && method === "GET") {
        const placeholders = MEMBER_ROLES.map(() => "?").join(", ");

        const result = await env.DB.prepare(`
          SELECT
            m.id,
            m.nickname,
            m.role,
            m.photo,
            m.games,
            m.join_date
          FROM members m
          LEFT JOIN accounts a ON a.id = m.account_id
          WHERE m.is_public = 1
            AND (
              m.account_id IS NULL
              OR (
                a.status = 'active'
                AND a.role IN (${placeholders})
              )
            )

          UNION ALL

          SELECT
            -a.id AS id,
            a.username AS nickname,
            a.role,
            '' AS photo,
            '' AS games,
            date('now') AS join_date
          FROM accounts a
          WHERE a.status = 'active'
            AND a.role IN (${placeholders})
            AND NOT EXISTS (
              SELECT 1
              FROM members m
              WHERE m.account_id = a.id
                 OR LOWER(TRIM(m.nickname)) = LOWER(TRIM(a.username))
            )

          ORDER BY join_date DESC, nickname COLLATE NOCASE ASC
        `).bind(...MEMBER_ROLES, ...MEMBER_ROLES).all();

        return json({
          ok: true,
          members: result.results || []
        });
      }

      // GESTIONE MEMBRI, GIOCHI, NOTIZIE, EVENTI
      const collectionMatch = path.match(
        /^\/api\/(members|games|news|events)(?:\/(\d+))?$/
      );

      if (collectionMatch) {
        const name = collectionMatch[1];
        const id = collectionMatch[2] ? Number(collectionMatch[2]) : null;

        let account;

        if (name === "members") {
          const access = await requirePermission(
            request,
            env,
            "members.manage"
          );

          if (access.error) return access.error;
          account = access.account;
        } else {
          account = method === "GET"
            ? await getAccount(request, env)
            : await requireAccount(request, env);
        }

        if (method !== "GET" && !account) {
          return json({ ok: false, error: "Accesso richiesto." }, 401);
        }

        return collectionRequest(request, env, account, name, id);
      }

      // API NON RICONOSCIUTA
      if (path.startsWith("/api/")) {
        return json({ ok: false, error: "Endpoint non trovato." }, 404);
      }

      // FILE STATICI
      return env.ASSETS.fetch(request);

    } catch (error) {
      console.error("ERRORE WORKER:", error?.message);
      return json({ ok: false, error: "Errore interno del server." }, 500);
    }
  }
};


const encoder = new TextEncoder();
const SESSION_DURATION = 7 * 24 * 60 * 60;

function json(data, status = 200, extraHeaders = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function toHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;

  let diff = a.length ^ b.length;
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }

  return diff === 0;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 100000;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );

  const derived = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations,
    hash: "SHA-256"
  }, key, 256);

  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(derived)}`;
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;

    const iterations = Number(parts[1]);

    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 100000) {
      return false;
    }

    if (!/^[a-f0-9]{32}$/i.test(parts[2])) return false;
    if (!/^[a-f0-9]{64}$/i.test(parts[3])) return false;

    const salt = new Uint8Array(
      parts[2].match(/.{2}/g).map(x => parseInt(x, 16))
    );

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );

    const derived = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    }, key, 256);

    return safeEqual(toHex(derived), parts[3]);
  } catch {
    return false;
  }
}

async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(token)
  );

  return toHex(digest);
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";

  for (const part of cookie.split(";")) {
    const index = part.indexOf("=");

    if (index < 0) continue;

    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();

    if (key === name) return value;
  }

  return null;
}

function sessionCookie(token) {
  return `ipugliesi_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`;
}

function clearSessionCookie() {
  return "ipugliesi_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";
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
      ? "SuperAdmin"
      : account.role,
    status: account.status
  };
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");

  if (!origin) return false;

  return origin === new URL(request.url).origin;
}

async function createSession(accountId, env) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + SESSION_DURATION;

  await env.DB.prepare(
    "DELETE FROM admin_sessions WHERE expires_at <= ?"
  ).bind(now).run();

  await env.DB.prepare(`
    INSERT INTO admin_sessions (admin_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).bind(accountId, tokenHash, expiresAt).run();

  return token;
}

async function getAccount(request, env) {
  const token = getCookie(request, "ipugliesi_session");

  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);

  return await env.DB.prepare(`
    SELECT accounts.id, accounts.username, accounts.email,
           accounts.role, accounts.status
    FROM admin_sessions
    INNER JOIN accounts ON accounts.id = admin_sessions.admin_id
    WHERE admin_sessions.token_hash = ?
    AND admin_sessions.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, now).first();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // CONTROLLO DATABASE
    if (path === "/api/health" && method === "GET") {
      try {
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).all();

        return json({
          ok: true,
          project: "iPugliesi",
          database: "connected",
          tables: (result.results || []).map(row => row.name)
        });
      } catch (error) {
        console.error("DATABASE HEALTH:", error?.message);
        return json({ ok: false, database: "error" }, 500);
      }
    }

    // REGISTRAZIONE
    if (path === "/api/register" && method === "POST") {
      try {
        if (!validOrigin(request)) {
          return json({
            ok: false,
            error: "Richiesta non autorizzata."
          }, 403);
        }

        const body = await request.json();

        const username = typeof body.username === "string"
          ? body.username.trim()
          : "";

        const email = typeof body.email === "string"
          ? body.email.trim().toLowerCase()
          : "";

        const password = typeof body.password === "string"
          ? body.password
          : "";

        if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) {
          return json({
            ok: false,
            error: "Username non valido. Usa da 3 a 24 caratteri."
          }, 400);
        }

        if (email.length > 254 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return json({
            ok: false,
            error: "Inserisci un indirizzo email valido."
          }, 400);
        }

        if (password.length < 8 || password.length > 128) {
          return json({
            ok: false,
            error: "La password deve contenere almeno 8 caratteri e non più di 128."
          }, 400);
        }

        const existing = await env.DB.prepare(`
          SELECT id FROM accounts
          WHERE username = ? COLLATE NOCASE
             OR email = ? COLLATE NOCASE
          LIMIT 1
        `).bind(username, email).first();

        if (existing) {
          return json({
            ok: false,
            error: "Username o email già registrati."
          }, 409);
        }

        const passwordHash = await hashPassword(password);

        const result = await env.DB.prepare(`
          INSERT INTO accounts (username, email, password_hash, role, status)
          VALUES (?, ?, ?, 'Aspirante', 'active')
        `).bind(username, email, passwordHash).run();

        const accountId = result.meta.last_row_id;
        const token = await createSession(accountId, env);

        const account = await env.DB.prepare(`
          SELECT id, username, email, role, status
          FROM accounts WHERE id = ?
        `).bind(accountId).first();

        return json({
          ok: true,
          message: "Account creato correttamente.",
          account: publicAccount(account)
        }, 201, {
          "Set-Cookie": sessionCookie(token)
        });

      } catch (error) {
        console.error("ERRORE REGISTRAZIONE:", error?.message);

        return json({
          ok: false,
          error: "Errore durante la registrazione."
        }, 500);
      }
    }

    // LOGIN
    if (path === "/api/login" && method === "POST") {
      try {
        if (!validOrigin(request)) {
          return json({
            ok: false,
            error: "Richiesta non autorizzata."
          }, 403);
        }

        const body = await request.json();

        const identifier = typeof body.username === "string"
          ? body.username.trim()
          : "";

        const password = typeof body.password === "string"
          ? body.password
          : "";

        if (!identifier || identifier.length > 254 ||
            password.length < 1 || password.length > 128) {
          return json({
            ok: false,
            error: "Username, email o password non validi."
          }, 400);
        }

        const account = await env.DB.prepare(`
          SELECT id, username, email, password_hash, role, status
          FROM accounts
          WHERE username = ? COLLATE NOCASE
             OR email = ? COLLATE NOCASE
          LIMIT 1
        `).bind(identifier, identifier.toLowerCase()).first();

        if (!account ||
            account.status !== "active" ||
            !(await verifyPassword(password, account.password_hash))) {
          return json({
            ok: false,
            error: "Credenziali non corrette."
          }, 401);
        }

        const token = await createSession(account.id, env);

        return json({
          ok: true,
          message: "Accesso effettuato.",
          account: publicAccount(account)
        }, 200, {
          "Set-Cookie": sessionCookie(token)
        });

      } catch (error) {
        console.error("ERRORE LOGIN:", error?.message);

        return json({
          ok: false,
          error: "Errore durante l'accesso."
        }, 500);
      }
    }

    // VERIFICA ACCOUNT
    if (path === "/api/me" && method === "GET") {
      try {
        const account = await getAccount(request, env);

        if (!account || account.status !== "active") {
          return json({
            ok: false,
            authenticated: false
          }, 401);
        }

        return json({
          ok: true,
          authenticated: true,
          account: publicAccount(account)
        });
      } catch (error) {
        console.error("ERRORE SESSIONE:", error?.message);

        return json({
          ok: false,
          authenticated: false
        }, 500);
      }
    }

    // LOGOUT
    if (path === "/api/logout" && method === "POST") {
      try {
        if (!validOrigin(request)) {
          return json({
            ok: false,
            error: "Richiesta non autorizzata."
          }, 403);
        }

        const token = getCookie(request, "ipugliesi_session");

        if (token && /^[a-f0-9]{64}$/.test(token)) {
          const tokenHash = await hashToken(token);

          await env.DB.prepare(
            "DELETE FROM admin_sessions WHERE token_hash = ?"
          ).bind(tokenHash).run();
        }

        return json({
          ok: true,
          message: "Disconnessione effettuata."
        }, 200, {
          "Set-Cookie": clearSessionCookie()
        });
      } catch (error) {
        console.error("ERRORE LOGOUT:", error?.message);

        return json({
          ok: false,
          error: "Errore durante la disconnessione."
        }, 500);
      }
    }

    // PROTEZIONE PAGINA AMMINISTRATIVA
    if (path === "/admin.html" && method === "GET") {
      const account = await getAccount(request, env);

      if (!account || account.status !== "active") {
        return Response.redirect(
          new URL("/login.html", url),
          302
        );
      }

      if (!isSuperAdmin(account)) {
        return new Response("Accesso non autorizzato.", {
          status: 403,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }
    }

    // ELENCO ACCOUNT - SOLO SUPERADMIN
    if (path === "/api/admin/accounts" && method === "GET") {
      try {
        const account = await getAccount(request, env);

        if (!account || account.status !== "active" ||
            !isSuperAdmin(account)) {
          return json({
            ok: false,
            error: "Accesso negato."
          }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT id, username, email, role, status, created_at
          FROM accounts
          ORDER BY id ASC
        `).all();

        return json({
          ok: true,
          accounts: result.results || []
        });

      } catch (error) {
        console.error("ERRORE ELENCO ACCOUNT:", error?.message);

        return json({
          ok: false,
          error: "Impossibile caricare gli account."
        }, 500);
      }
    }

    // MODIFICA RUOLO E STATO - SOLO SUPERADMIN
    if (/^\/api\/admin\/accounts\/\d+$/.test(path) && method === "PATCH") {
      try {
        if (!validOrigin(request)) {
          return json({
            ok: false,
            error: "Richiesta non autorizzata."
          }, 403);
        }

        const account = await getAccount(request, env);

        if (!account || account.status !== "active" ||
            !isSuperAdmin(account)) {
          return json({
            ok: false,
            error: "Accesso negato."
          }, 403);
        }

        const targetId = Number(path.split("/").pop());
        const body = await request.json();

        const allowedRoles = [
          "Founder",
          "Co-Founder",
          "Admin",
          "Moderatore",
          "Responsabile Operativo",
          "Caposquadra",
          "Veterano",
          "Elite",
          "Membro",
          "Recluta",
          "Aspirante"
        ];

        if (
          !Number.isSafeInteger(targetId) ||
          !allowedRoles.includes(body.role) ||
          !["active", "suspended"].includes(body.status)
        ) {
          return json({
            ok: false,
            error: "Ruolo o stato non valido."
          }, 400);
        }

        const target = await env.DB.prepare(`
          SELECT id, username, role
          FROM accounts
          WHERE id = ?
        `).bind(targetId).first();

        if (!target) {
          return json({
            ok: false,
            error: "Account non trovato."
          }, 404);
        }

        if (
          target.username.toLowerCase() === "superadmin" ||
          target.role === "SuperAdmin" ||
          target.id === account.id
        ) {
          return json({
            ok: false,
            error: "Non puoi modificare l'account SuperAdmin."
          }, 403);
        }

        await env.DB.prepare(`
          UPDATE accounts
          SET role = ?, status = ?
          WHERE id = ?
        `).bind(body.role, body.status, targetId).run();

        if (body.status === "suspended") {
          await env.DB.prepare(`
            DELETE FROM admin_sessions
            WHERE admin_id = ?
          `).bind(targetId).run();
        }

        return json({
          ok: true,
          message: "Account aggiornato correttamente."
        });

      } catch (error) {
        console.error("ERRORE MODIFICA ACCOUNT:", error?.message);

        return json({
          ok: false,
          error: "Errore durante la modifica dell'account."
        }, 500);
      }
    }

    // FILE STATICI
    return env.ASSETS.fetch(request);
  }
};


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
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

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

  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(derived)}`;
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);

    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 100000) {
      return false;
    }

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

    const derived = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations,
        hash: "SHA-256"
      },
      key,
      256
    );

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

async function getAdmin(request, env) {
  const token = getCookie(request, "ipugliesi_session");

  if (!token || !/^[a-f0-9]{64}$/.test(token)) {
    return null;
  }

  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);

  const session = await env.DB.prepare(`
    SELECT admins.id, admins.username
    FROM admin_sessions
    INNER JOIN admins ON admins.id = admin_sessions.admin_id
    WHERE admin_sessions.token_hash = ?
    AND admin_sessions.expires_at > ?
  `).bind(tokenHash, now).first();

  return session || null;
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

        return json({
          ok: false,
          database: "error"
        }, 500);
      }
    }

    // LOGIN AMMINISTRATORE
    if (path === "/api/login" && method === "POST") {
      try {
        const body = await request.json();
        const username = body.username;
        const password = body.password;

        if (
          typeof username !== "string" ||
          typeof password !== "string" ||
          username.length > 100 ||
          password.length < 1 ||
          password.length > 128
        ) {
          return json({
            ok: false,
            error: "Credenziali non valide."
          }, 400);
        }

        const admin = await env.DB.prepare(
          "SELECT id, username, password_hash FROM admins WHERE username = ?"
        ).bind(username).first();

        if (!admin || !(await verifyPassword(password, admin.password_hash))) {
          return json({
            ok: false,
            error: "Username o password non corretti."
          }, 401);
        }

        // Crea un token casuale per la sessione.
        const token = toHex(
          crypto.getRandomValues(new Uint8Array(32))
        );

        const tokenHash = await hashToken(token);
        const expiresAt = Math.floor(Date.now() / 1000) + SESSION_DURATION;

        // Elimina le sessioni scadute.
        await env.DB.prepare(
          "DELETE FROM admin_sessions WHERE expires_at <= ?"
        ).bind(Math.floor(Date.now() / 1000)).run();

        // Salva soltanto l'hash del token.
        await env.DB.prepare(
          "INSERT INTO admin_sessions (admin_id, token_hash, expires_at) VALUES (?, ?, ?)"
        ).bind(admin.id, tokenHash, expiresAt).run();

        return json({
          ok: true,
          message: "Accesso effettuato.",
          username: admin.username
        }, 200, {
          "Set-Cookie": sessionCookie(token)
        });

      } catch (error) {
        console.error("ERRORE LOGIN:", error?.name, error?.message);

        return json({
          ok: false,
          error: "Errore durante l'accesso."
        }, 500);
      }
    }

    // VERIFICA SESSIONE
    if (path === "/api/me" && method === "GET") {
      try {
        const admin = await getAdmin(request, env);

        if (!admin) {
          return json({
            ok: false,
            authenticated: false
          }, 401);
        }

        return json({
          ok: true,
          authenticated: true,
          username: admin.username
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

    // SERVIZIO FILE STATICI
    return env.ASSETS.fetch(request);
  }
};

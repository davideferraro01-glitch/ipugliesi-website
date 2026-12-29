
const encoder = new TextEncoder();

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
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
  const iterations = 310000;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Controllo del Worker e del database.
    if (url.pathname === "/api/health" && request.method === "GET") {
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
        console.error("ERRORE DATABASE HEALTH:", error);

        return json({
          ok: false,
          project: "iPugliesi",
          database: "error"
        }, 500);
      }
    }

    // Creazione protetta del primo SuperAdmin.
    if (url.pathname === "/api/setup-admin" && request.method === "POST") {
      try {
        if (!env.ADMIN_SETUP_KEY) {
          return json({
            ok: false,
            error: "Configurazione non disponibile."
          }, 503);
        }

        const contentType = request.headers.get("content-type") || "";

        if (!contentType.includes("application/json")) {
          return json({
            ok: false,
            error: "Formato richiesta non valido."
          }, 415);
        }

        const body = await request.json();
        const setupKey = body.setupKey;
        const password = body.password;

        if (!safeEqual(setupKey, env.ADMIN_SETUP_KEY)) {
          return json({
            ok: false,
            error: "Chiave non valida."
          }, 403);
        }

        if (
          typeof password !== "string" ||
          password.length < 12 ||
          password.length > 128
        ) {
          return json({
            ok: false,
            error: "La password deve contenere almeno 12 caratteri e non più di 128."
          }, 400);
        }

        const existing = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM admins"
        ).first();

        if (!existing || existing.total !== 0) {
          return json({
            ok: false,
            error: "La configurazione iniziale è già stata completata."
          }, 409);
        }

        const passwordHash = await hashPassword(password);

        await env.DB.prepare(
          "INSERT INTO admins (username, password_hash) SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM admins)"
        ).bind("SuperAdmin", passwordHash).run();

        const created = await env.DB.prepare(
          "SELECT id FROM admins WHERE username = ?"
        ).bind("SuperAdmin").first();

        if (!created) {
          return json({
            ok: false,
            error: "Creazione non completata. Riprova."
          }, 409);
        }

        return json({
          ok: true,
          message: "Account SuperAdmin creato correttamente.",
          username: "SuperAdmin"
        }, 201);

      } catch (error) {
        console.error("ERRORE SETUP ADMIN:", error);

        return json({
          ok: false,
          error: "Errore durante la configurazione iniziale."
        }, 500);
      }
    }

    // Tutte le altre richieste vengono servite dal sito.
    return env.ASSETS.fetch(request);
  }
};

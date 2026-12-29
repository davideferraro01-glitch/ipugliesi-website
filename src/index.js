export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // API di controllo: verifica che il Worker raggiunga il database D1.
    if (url.pathname === "/api/health" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).all();

        return Response.json({
          ok: true,
          project: "iPugliesi",
          database: "connected",
          tables: (result.results || []).map(row => row.name)
        });
      } catch (error) {
        return Response.json({
          ok: false,
          project: "iPugliesi",
          database: "error",
          message: "Il Worker è attivo, ma il collegamento D1 deve essere controllato."
        }, { status: 500 });
      }
    }

    // Le pagine HTML, CSS e JavaScript sono servite come risorse statiche.
    return env.ASSETS.fetch(request);
  }
};

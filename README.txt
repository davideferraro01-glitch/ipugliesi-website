iPUGLIESI — Cloudflare Worker

Questa cartella contiene il sito pubblico già esistente e un Worker Cloudflare
predisposto per collegare il database D1.

STRUTTURA
- public/: pagine HTML, CSS e JavaScript del sito
- src/index.js: Worker che gestisce /api/health e serve il sito
- wrangler.jsonc: configurazione Worker, risorse statiche e binding D1
- package.json: dipendenza Wrangler

IMPORTANTE
Prima del deploy, in wrangler.jsonc sostituire:
INSERISCI_QUI_IL_DATABASE_ID
con il Database ID reale di ipugliesi-db, visibile nella pagina del database D1.

Il binding D1 si chiama DB.
L'endpoint /api/health controlla la connessione e mostra le tabelle trovate.

Il progetto non contiene ancora una dashboard amministrativa né un sistema di
login: questi saranno aggiunti dopo aver verificato il deploy e il collegamento
al database. Non rendere pubblici segreti, password o token.

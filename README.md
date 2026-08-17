# VulnShop - Intentionally Vulnerable E-commerce App (DAST Training)

⚠️ **This application is deliberately insecure.** It exists to give a DAST
tool (Checkmarx) and manual testers something real to find. Never deploy it
on the open internet, never reuse its code patterns, never put real user
data in it. Run it only in an isolated lab/CI environment.

## What's inside

- **Storefront + API** (`api/`, `frontend/`) - a small Node/Express +
  SQLite e-commerce app: products, search, reviews, cart/checkout, orders,
  an admin panel, JWT-based auth.
- **A second, dedicated authenticated API surface** (`/api/vapi/*`,
  `api/routes/vulnerable-api.js`) modeled on the OWASP API Security Top 10
  (BOLA, BFLA, excessive data exposure, mass assignment, improper assets
  management) - kept separate so you can scan it as its own target/profile.
- **A vulnerable JWT implementation** (`api/utils/jwt.js`) that accepts
  `"alg":"none"`, never checks expiry, uses a weak hardcoded secret, and
  trusts the `role` claim without a DB lookup - used by *both* API surfaces
  above, so forging a token compromises the whole app.
- Full catalog of every inserted bug, with CWE/OWASP mapping: see
  [`VULNERABILITIES.md`](./VULNERABILITIES.md).
- Checkmarx DAST setup walkthrough (auth config, scan profiles, OpenAPI
  import for the API scan): see
  [`checkmarx/CHECKMARX-DAST-GUIDE.md`](./checkmarx/CHECKMARX-DAST-GUIDE.md).

## Quick start (Docker)

```bash
git clone <your-fork-of-this-repo>
cd vulnerable-ecommerce
docker compose up -d --build
curl http://localhost:3000/api/health
```

The app is now on `http://localhost:3000`. Storefront at `/`, admin UI at
`/admin.html`, login at `/login.html`.

Seed accounts:

| username | password   | role  |
|----------|-----------|-------|
| admin    | Admin@123 | admin |
| alice    | Password1 | user  |
| bob      | Password1 | user  |

## Quick start (no Docker)

```bash
cd api
npm install
node server.js
```

## Pushing this to your own GitHub repo

```bash
cd vulnerable-ecommerce
git init
git add .
git commit -m "Intentionally vulnerable e-commerce app for DAST training"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

A minimal CI workflow that just builds the Docker image on push is included
at `.github/workflows/docker-build.yml` - it does **not** publish the image
anywhere public; adapt it if you want to push to a private registry for your
Checkmarx scanner to pull from.

## Running the Checkmarx DAST scan

See [`checkmarx/CHECKMARX-DAST-GUIDE.md`](./checkmarx/CHECKMARX-DAST-GUIDE.md)
for:
1. Authenticated crawl scan of the whole storefront
2. A separate API-scan profile against `/api/vapi` using the included
   OpenAPI spec (`checkmarx/openapi-vapi.yaml`)
3. How to manually confirm the JWT `alg:none` / weak-secret attacks
   alongside the automated scan (DAST tools generally need a custom
   script/rule to catch these on their own)

## Repo layout

```
vulnerable-ecommerce/
├── Dockerfile
├── docker-compose.yml
├── VULNERABILITIES.md          <- full bug catalog w/ CWE & OWASP mapping
├── checkmarx/
│   ├── CHECKMARX-DAST-GUIDE.md
│   └── openapi-vapi.yaml       <- import into Checkmarx API scan
├── api/
│   ├── server.js
│   ├── db/init.js              <- seed data
│   ├── middleware/auth.js      <- vulnerable auth middleware
│   ├── utils/jwt.js            <- vulnerable JWT sign/verify
│   └── routes/
│       ├── auth.js             <- SQLi, mass assignment
│       ├── products.js         <- SQLi, path traversal
│       ├── reviews.js          <- stored XSS
│       ├── cart.js             <- price/discount tampering
│       ├── orders.js           <- BOLA/BFLA, mass assignment
│       ├── admin.js            <- BFLA, cmd injection, SSRF
│       ├── vulnerable-api.js   <- the separate authenticated "vapi" API
│       └── legacy-v1.js        <- unauthenticated shadow API
└── frontend/                   <- static HTML/JS storefront (unsanitized
                                    innerHTML sinks on purpose)
```

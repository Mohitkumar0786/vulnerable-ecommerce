# VulnShop - Intentional Vulnerability Catalog

Every entry below was inserted on purpose for DAST/pentest training. Grep the
codebase for the ID (e.g. `VULN-JWT-02`) to jump straight to the vulnerable
line.

## Authentication / JWT (`api/utils/jwt.js`, `api/middleware/auth.js`)

| ID | Description | CWE | OWASP |
|----|---|---|---|
| VULN-JWT-01 | Weak, hardcoded JWT signing secret in source | CWE-798 | A02/A07 |
| VULN-JWT-02 | `"alg":"none"` accepted - signature check skipped entirely | CWE-347 | A02/A07 |
| VULN-JWT-03 | No `exp` claim set/validated - tokens never expire | CWE-613 | A07 |
| VULN-JWT-04 | Algorithm read from attacker-controlled header (alg confusion) | CWE-347 | A02/A07 |
| VULN-JWT-05 | `role` claim trusted directly from token, no DB re-check | CWE-863 | A01 |
| VULN-AUTHN-01 | No rate limiting / lockout on login | CWE-307 | A07 |
| VULN-AUTHN-02 | Passwords stored & compared in plaintext | CWE-256 | A02 |

## Injection

| ID | Location | Type | CWE |
|----|---|---|---|
| VULN-SQLI-01 | `POST /api/auth/login` | SQL injection (auth bypass) | CWE-89 |
| VULN-SQLI-02 | `GET /api/products?search=` | SQL injection (UNION-based data exfil) | CWE-89 |
| VULN-SQLI-03 | `GET /api/products/:id` | SQL injection | CWE-89 |
| VULN-SQLI-04 | `GET /api/reviews/:productId` | SQL injection | CWE-89 |
| VULN-SQLI-05 | `GET /api/orders/:id` | SQL injection | CWE-89 |
| VULN-SQLI-06 | `GET /api/vapi/users/:id/profile` | SQL injection | CWE-89 |
| VULN-SQLI-07 | `GET /api/vapi/search` | SQL injection | CWE-89 |
| VULN-CMDI-01 | `POST /api/admin/export` | OS command injection | CWE-78 |
| VULN-INJECTION-01 | `POST /api/vapi/support/ticket` | Log injection / stored XSS sink | CWE-117 |
| VULN-XSS-01 | `POST /api/reviews` -> rendered via `innerHTML` | Stored XSS | CWE-79 |
| VULN-XSS-02 | `frontend/js/app.js` innerHTML sinks | Stored/DOM XSS | CWE-79 |

## Broken access control (OWASP API Top 10 style)

| ID | Location | Type | CWE |
|----|---|---|---|
| VULN-IDOR-01 | `GET /api/products/:id` | Object enumeration | CWE-639 |
| VULN-BOLA-01 | `GET /api/orders/:id` | Broken object-level authz | CWE-639 |
| VULN-BOLA-02 | `GET /api/vapi/users/:id/profile` | Broken object-level authz | CWE-639 |
| VULN-BOLA-03 | `GET/POST /api/vapi/wallet/:userId[/topup]` | Broken object-level authz | CWE-639 |
| VULN-BOLA-04 | `GET /api/vapi/support/tickets` | Returns all users' data | CWE-639 |
| VULN-BFLA-01 | `GET /api/orders` | Broken function-level authz | CWE-862 |
| VULN-BFLA-02 | `GET /api/admin/users-alt` | Admin function missing admin check | CWE-862 |
| VULN-BFLA-03 | `GET /api/vapi/admin/stats` | "admin" path, only auth checked | CWE-862 |
| VULN-API9-IAM | `GET/… /api/v1/*` | Shadow/legacy API, no auth at all | CWE-1059-ish |

## Data exposure / misconfiguration

| ID | Location | Type | CWE |
|----|---|---|---|
| VULN-INFOLEAK-01 | `/api/auth/login` on DB error | Raw SQL/error reflected to client | CWE-209 |
| VULN-INFOLEAK-02 | `/api/auth/login`, `/register` | Full user record (incl. password/ssn/api_key) returned | CWE-200 |
| VULN-INFOLEAK-03 | `/api/products*` | Internal-only `internal_cost` field leaked | CWE-200 |
| VULN-INFOLEAK-04 | `/api/vapi/admin/stats` | Full `process.env` leaked | CWE-200 |
| VULN-INFOLEAK-05 | Global error handler | Stack traces returned to client | CWE-209 |
| VULN-API3-EDE | `/api/vapi/users/:id/profile`, `/api/vapi/coupons` | Excessive data exposure | CWE-213 |
| VULN-CORS-01 | `server.js` | Reflects any Origin + credentials:true | CWE-942 |
| VULN-HEADERS-01 | `server.js` | No CSP/HSTS/X-Frame-Options/etc. | CWE-693 |
| VULN-PATHTRAVERSAL-01 | `GET /api/products/image/:filename` | Path traversal / arbitrary file read | CWE-22 |
| VULN-FILEUPLOAD-01 | `POST /api/upload` | Unrestricted file upload | CWE-434 |
| VULN-SSRF-01 | `POST /api/admin/fetch-product-image` | Server-side request forgery | CWE-918 |

## Business logic

| ID | Location | Type |
|----|---|---|
| VULN-MASSASSIGN-01 | `POST /api/auth/register` | Client can self-assign `role:"admin"` |
| VULN-MASSASSIGN-02 | `PATCH /api/orders/:id` | Full body merged into row, no field allow-list |
| VULN-BIZLOGIC-01 | `POST /api/cart/checkout` | Client-supplied price trusted (price tampering) |
| VULN-BIZLOGIC-02 | `POST /api/cart/checkout` | Client-supplied discount % trusted |
| VULN-BIZLOGIC-03 | `POST /api/vapi/wallet/:userId/topup` | Unvalidated top-up amount (negative/huge) |

## Not-yet-mapped ideas (left as exercises)

- Add rate limiting bypass via `X-Forwarded-For` spoofing once rate limiting
  is introduced.
- Add a GraphQL endpoint with introspection enabled + no depth limiting
  for a batching/DoS exercise.
- Add a real refresh-token flow with a token-reuse/replay bug.

---
**Reminder:** this app has no real hardening anywhere. Do not deploy it
outside an isolated, non-internet-facing test environment.

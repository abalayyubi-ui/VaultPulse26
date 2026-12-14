# VaultPulse

Personal finance and smart cashflow management. Register a private account, log income and expenses, set monthly category budgets, and track savings goals. Every ledger query is scoped to the authenticated user.

## Architecture

- **Runtime:** Node.js 20+ (`server.js`)
- **API:** Express REST on `0.0.0.0:${PORT}`
- **Database:** PostgreSQL via `pg` (`DATABASE_URL`)
- **Frontend:** Single-page app in `public/index.html` (Tailwind CSS CDN, Chart.js CDN, vanilla JavaScript — no build step)
- **Auth:** Custom email/password (`bcryptjs` 10 rounds, JWT HS256, 24h expiry). No SSO.

On startup the server runs `CREATE TABLE IF NOT EXISTS` for `users`, `transactions`, `budgets`, and `savings_goals`.

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_URL` | Yes | PostgreSQL connection string |
| `PORT` | No | Listen port. Default `3000` |
| `NODE_ENV` | No | `production` enables TLS to Postgres (`ssl: { rejectUnauthorized: false }`) and refuses to start without `JWT_SECRET`. Local/Docker leave SSL off. |
| `JWT_SECRET` | Yes in production | Signing key for access tokens. Default is a development-only fallback. |

Copy `.env.example` to `.env` for local runs.

## Security features

- Helmet (CSP, no sniff, referrer policy, frame ancestors none)
- Global API rate limit plus a stricter limiter on `/api/auth/register` and `/api/auth/login`
- JSON body size cap (32kb)
- Passwords hashed with bcrypt (10 salt rounds); `password_hash` is never returned
- JWT in the `Authorization: Bearer` header (not cookies) with `verifyToken` on `/api/dashboard`, `/api/transactions`, `/api/budgets`, and `/api/goals`
- Tenant isolation: `user_id` is taken only from the verified token. Updates and deletes always include `WHERE id = $n AND user_id = $token`
- Parameterized SQL only
- Category and type allowlists, amount/date/email validation
- Production stack traces are not leaked to clients
- Container runs as non-root `USER node`

## API

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | No | `{ full_name, email, password }` |
| `POST` | `/api/auth/login` | No | `{ email, password }` |
| `GET` | `/api/auth/me` | Bearer | Current user |
| `GET` | `/api/dashboard` | Bearer | Month KPIs, 6-month cashflow, spend breakdown, budgets, recent activity |
| `GET/POST` | `/api/transactions` | Bearer | List / create |
| `PUT/DELETE` | `/api/transactions/:id` | Bearer | Owner-only |
| `GET/POST` | `/api/budgets` | Bearer | One budget per expense category |
| `PUT/DELETE` | `/api/budgets/:id` | Bearer | Owner-only |
| `GET/POST` | `/api/goals` | Bearer | Savings goals |
| `POST` | `/api/goals/:id/contribute` | Bearer | Increase `saved_amount` |
| `PUT/DELETE` | `/api/goals/:id` | Bearer | Owner-only |
| `GET` | `/health` | No | Liveness / DB ping |

## Local development

Requires Node.js 20+ and PostgreSQL.

```bash
cp .env.example .env
# set DATABASE_URL to your local Postgres
npm install
npm start
```

Open [http://localhost:3000](http://localhost:3000).

## Docker (app + Postgres)

```bash
docker compose up --build
```

The app is at [http://localhost:3000](http://localhost:3000). SSL is disabled because `NODE_ENV` is `development`, which matches local Docker networking.

## Cloud deployment

1. Provision a PostgreSQL instance and set `DATABASE_URL`.
2. Set `NODE_ENV=production`, `PORT` (or rely on the platform), and a strong unique `JWT_SECRET`.
3. Build and run the image:

```bash
docker build -t vaultpulse .
docker run --rm -p 3000:3000 \
  -e NODE_ENV=production \
  -e DATABASE_URL="$DATABASE_URL" \
  -e JWT_SECRET="$JWT_SECRET" \
  vaultpulse
```

4. Point a reverse proxy or platform health check at `GET /health`.

The container listens on `0.0.0.0:3000` as user `node`.

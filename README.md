# Reimbersment

Personal and team expense tracking ledger with JWT authentication, monthly category breakdowns, and 6-character read-only share tokens.

- **Live Deployment:** https://reimbersment.vercel.app
- **Interactive 60fps Intro:** https://reimbersment.vercel.app/intro.html

## Directory Structure

```text
reimbersment/
├── public/                        # Static web UI, custom SVG logo, intro.html, promo.mp4, legal pages
├── server.js                      # Express REST API, JWT auth, rate limiters, Mongoose models
├── schema.sql                     # Reference relational schema
├── render.yaml                    # Render Node.js web service Blueprint
├── package.json
└── README.md
```

## Quick Start

### 1. Configure Environment & Install

```bash
npm install
cp .env.example .env
```

Set `MONGODB_URI` and `JWT_SECRET` in `.env` (required at startup).

### 2. Run Locally

```bash
npm start
```

Open `http://localhost:3000`.

## Core Pipeline

1. **Authentication:** Email/password accounts hashed with `bcryptjs` and authenticated via signed `jsonwebtoken` tokens (`authLimiter`: 20 requests / 15 min).
2. **Expense Ledgers:** Track monthly expenses across 6 categories (`Food`, `Travel`, `Study`, `Fun`, `Shopping`, `Other`) with live category breakdown bars.
3. **Read-Only Token Sharing:** Owners generate share codes (`joinLimiter`: 10 attempts / 15 min) so collaborators can inspect monthly totals without edit permissions.

## Technical Notes

- **Hardened Configuration:** `server.js` fails fast if `MONGODB_URI` or `JWT_SECRET` is absent and restricts static serving to `public/`.
- **Deployment:** Frontend + Express service is configured for Render via `render.yaml` and published at `https://reimbersment.vercel.app`.

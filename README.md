# CheckBan API

WhatsApp number ban-status checker as a standalone REST API — built on `checkBanStatus` extracted from [bail-lite](https://github.com/Lord-Samuel/bail-lite). Stateless: no WhatsApp session, no QR, no auth storage. Each check is a single HTTPS call to WhatsApp's registration endpoint with throwaway credentials.

## Usage

```
GET /api/checkban?number=254712345678
GET /api/checkban?number=+254 712 345 678&diagnostic=true
```

Response:
```json
{
  "success": true,
  "number": "+254712345678",
  "status": "active",          // active | banned | blocked | not_registered | rate_limited | unknown
  "isBanned": false,
  "isNeedOfficialWa": false,
  "banInfo": null              // { banType, violationType, canAppeal, ... } when banned
}
```

Add `&diagnostic=true` for raw server fields. Optional `&countryCode=` hint when the number has no recognizable prefix.

## Env vars

| Var | Default | Purpose |
|---|---|---|
| `PORT` | 3000 | listen port |
| `RATE_LIMIT` | 10 | max checks per IP per window |
| `RATE_WINDOW_MS` | 60000 | window length |
| `API_KEY` | (off) | if set, require `?key=` or `x-api-key` header |
| `CHECK_TIMEOUT_MS` | 15000 | upstream timeout |

## Run

```bash
npm install
npm start
```

Docker: `docker build -t checkban-api . && docker run -p 3000:3000 checkban-api`

## Deploy on Render (free)

Push this repo → Render → New → Web Service → runtime **Node**, plan **Free**,
build `npm install`, start `npm start`. Health check path: `/health`.

## ⚠️ Caveats (inherited from bail-lite)

- This queries an **unofficial** WhatsApp endpoint; it can break or rate-limit at any time.
- Don't hammer: repeated lookups get `rate_limited` from WhatsApp itself. The per-IP limiter protects you.
- `banInfo` enrichment uses a hardcoded GraphQL access token from the bail-lite repo — treat it as unreliable (fails soft to `null`).
- Ban-status checks on numbers you don't own: same gray zone as the library itself. Personal/low-volume use only.

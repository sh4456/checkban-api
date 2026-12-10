import Fastify from 'fastify';
import { checkBanStatus } from './ban-checker.js';

const app = Fastify({ logger: { level: process.env.LOG_LEVEL || 'warn' }, trustProxy: ['127.0.0.1', '::1'] });

// ── per-IP rate limit: protects against hammering (WhatsApp itself rate-limits this endpoint) ──
const hits = new Map();
const LIMIT = parseInt(process.env.RATE_LIMIT || '10', 10);
const WINDOW = parseInt(process.env.RATE_WINDOW_MS || '60000', 10);

// periodic cleanup so the map doesn't grow forever
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of hits) if (now - rec.t > WINDOW * 2) hits.delete(ip);
}, WINDOW).unref();

app.addHook('onRequest', (req, reply, done) => {
  const now = Date.now();
  const rec = hits.get(req.ip) || { n: 0, t: now };
  if (now - rec.t > WINDOW) { rec.n = 0; rec.t = now; }
  rec.n++;
  hits.set(req.ip, rec);
  if (rec.n > LIMIT) return reply.code(429).send({ success: false, error: 'rate_limited_client', retryAfterMs: WINDOW });
  done();
});

// optional API-key gate (set API_KEY env to require ?key= or x-api-key header)
const API_KEY = process.env.API_KEY || '';
app.addHook('onRequest', (req, reply, done) => {
  if (!API_KEY) return done();
  const provided = req.headers['x-api-key'] || req.query.key;
  if (provided !== API_KEY) return reply.code(401).send({ success: false, error: 'unauthorized' });
  done();
});

app.get('/health', async () => ({ status: 'ok' }));

app.get('/', async () => ({
  service: 'checkban-api',
  usage: 'GET /api/checkban?number=254712345678[&diagnostic=true][&countryCode=254]',
  statuses: 'active | banned | blocked | not_registered | invalid_number | error | rate_limited | unknown'
}));

app.get('/api/checkban', async (req, reply) => {
  const { number, diagnostic, countryCode } = req.query;
  if (!number) return reply.code(400).send({ success: false, error: 'missing ?number= (international format, e.g. 254712345678)' });
  try {
    const r = await checkBanStatus(number, {
      diagnostic: diagnostic === 'true',
      countryCode,
      timeoutMs: parseInt(process.env.CHECK_TIMEOUT_MS || '15000', 10)
    });
    return { success: true, ...r };
  } catch (e) {
    const msg = String(e.message || e);
    if (/rate.?limit/i.test(msg)) return reply.code(502).send({ success: false, status: 'rate_limited', error: msg });
    return reply.code(400).send({ success: false, error: msg });
  }
});

const port = parseInt(process.env.PORT || '3000', 10);
app.listen({ port, host: '0.0.0.0' }).then(() => console.log(`checkban-api listening on :${port}`));

import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  decodeJwt, decodeSegment, extractTokens, isJwt, tokenStatus, asDate,
  formatDate, formatRelative, summarize, verifyHmac, base64UrlToBytes,
  bytesToBase64Url,
} from '../jwt.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const enc = (obj) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
const b64 = (text) => bytesToBase64Url(new TextEncoder().encode(text));

// ── 构造一个真实 HS256 令牌 ───────────────────────────────────────────────
async function sign(header, payload, secret) {
  const data = `${enc(header)}.${enc(payload)}`;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
  return `${data}.${bytesToBase64Url(mac)}`;
}

const now = Math.floor(Date.now() / 1000);
const header = { alg: 'HS256', typ: 'JWT', kid: 'k1' };
const payload = {
  iss: 'https://auth.example.com', sub: 'user_42', aud: 'web',
  exp: now + 3600, iat: now, scope: 'read:all',
};
const TOKEN = await sign(header, payload, 's3cret');

// ── decodeSegment ────────────────────────────────────────────────────────
assert.deepEqual(decodeSegment(enc({ a: 1 })).json, { a: 1 });
assert.equal(decodeSegment(enc({ a: '中文 é' })).json.a, '中文 é');
assert.equal(decodeSegment('').error, '该段为空');
assert.equal(decodeSegment('!!!').error, '不是合法的 base64url');
assert.equal(decodeSegment(b64('plain text')).error, '不是合法 JSON');
assert.equal(decodeSegment(b64('[1,2]')).error, '不是 JSON 对象');
// 无填充 base64url 必须能解（长度 % 4 === 2 或 3）
assert.equal(decodeSegment('eyJhIjoxfQ').json.a, 1);

// ── decodeJwt ────────────────────────────────────────────────────────────
const good = decodeJwt(TOKEN);
assert.equal(good.ok, true);
assert.deepEqual(good.header.json, header);
assert.deepEqual(good.payload.json, payload);
assert.equal(good.signatureBytes, 32);

assert.equal(decodeJwt('').error, '请输入 JWT');
assert.equal(decodeJwt('a.b').error, 'JWT 应为 3 段，当前 2 段');
assert.equal(decodeJwt('a.b.c.d.e').error.includes('JWE'), true);
assert.equal(decodeJwt(`Bearer ${TOKEN}`).ok, true);
assert.equal(decodeJwt(`"${TOKEN}"`).ok, true);
assert.equal(decodeJwt(`'${TOKEN}'`).ok, true);

// header 损坏但 payload 正常：仍返回 ok，供界面降级展示
const brokenHeader = decodeJwt(`xx.${enc(payload)}.sig`);
assert.equal(brokenHeader.ok, true);
assert.equal(brokenHeader.header.ok, false);
assert.equal(brokenHeader.payload.ok, true);

// 无签名段
const unsigned = decodeJwt(`${enc({ alg: 'none' })}.${enc(payload)}.`);
assert.equal(unsigned.ok, true);
assert.equal(unsigned.signatureBytes, 0);

// ── isJwt / extractTokens ────────────────────────────────────────────────
assert.equal(isJwt(TOKEN), true);
assert.equal(isJwt('not.a.jwt'), false);
assert.equal(isJwt(`${enc({ typ: 'JWT' })}.${enc(payload)}.sig`), false, '缺 alg 不算 JWT');

const noise = `curl -H "Authorization: Bearer ${TOKEN}" https://api.example.com/v1/me`;
assert.deepEqual(extractTokens(noise), [TOKEN]);

const two = `${TOKEN} and again ${TOKEN} plus ${await sign(header, { sub: 'u2' }, 'x')}`;
assert.equal(extractTokens(two).length, 2, '同一令牌只出现一次');
assert.deepEqual(extractTokens('nothing here'), []);
assert.deepEqual(extractTokens(null), []);
assert.deepEqual(extractTokens(undefined), []);
assert.deepEqual(extractTokens('1.2.3'), [], '短段不会被误判');

// ── 时间声明 ─────────────────────────────────────────────────────────────
assert.equal(asDate(1700000000).getTime(), 1700000000000);
assert.equal(asDate(1700000000000).getTime(), 1700000000000);
assert.equal(asDate('1700000000'), null);
assert.equal(asDate(NaN), null);
assert.equal(asDate(1e15), null, '超出合理年份范围的值不是时间');
assert.equal(asDate(-1e15), null);
assert.equal(asDate(1).getTime(), 1000, '小数值按秒解释');

assert.match(formatDate(new Date(1700000000000), 'UTC'), /^2023-11-14 22:13:20$/);
assert.equal(formatDate(new Date(0), 'UTC'), '1970-01-01 00:00:00');

assert.equal(formatRelative(Date.now() + 3 * 864e5).endsWith('天后'), true);
assert.equal(formatRelative(Date.now() - 12 * 6e4).endsWith('分钟前'), true);
assert.equal(formatRelative(Date.now()), '刚刚');

assert.equal(tokenStatus({ exp: now - 10 }).state, 'expired');
assert.equal(tokenStatus({ exp: now + 10 }).state, 'valid');
assert.equal(tokenStatus({ nbf: now + 10, exp: now + 20 }).state, 'notyet');
assert.equal(tokenStatus({ sub: 'x' }).state, 'unknown');
assert.equal(tokenStatus(null).state, 'unknown');
// nbf 已过、exp 未到：valid
assert.equal(tokenStatus({ nbf: now - 10, exp: now + 10 }).state, 'valid');

// ── summarize ────────────────────────────────────────────────────────────
assert.equal(summarize({ sub: 'u1', iss: 'issuer' }), 'u1 · issuer');
assert.equal(summarize({ email: 'a@b.c' }), 'a@b.c');
assert.equal(summarize({}), '');
assert.equal(summarize(null), '');

// ── verifyHmac ───────────────────────────────────────────────────────────
assert.equal((await verifyHmac(TOKEN, 's3cret')).verified, true);
assert.equal((await verifyHmac(TOKEN, 'wrong')).verified, false);

const hs512 = await (async () => {
  const data = `${enc({ alg: 'HS512' })}.${enc(payload)}`;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode('k'), { name: 'HMAC', hash: 'SHA-512' }, false, ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
  return `${data}.${bytesToBase64Url(mac)}`;
})();
assert.equal((await verifyHmac(hs512, 'k')).verified, true);

const rsa = `${enc({ alg: 'RS256' })}.${enc(payload)}.sig`;
assert.equal((await verifyHmac(rsa, 'k')).verified, null);
assert.match((await verifyHmac(rsa, 'k')).error, /需公钥/);
assert.equal((await verifyHmac(`${enc({ alg: 'none' })}.${enc(payload)}.`, 'k')).verified, null);
assert.equal((await verifyHmac('a.b', 'k')).ok, false);

// ── 篡改检测 ─────────────────────────────────────────────────────────────
const forged = `${enc(header)}.${enc({ ...payload, sub: 'admin' })}.${TOKEN.split('.')[2]}`;
assert.equal((await verifyHmac(forged, 's3cret')).verified, false, '改 payload 后签名必须失效');

// ── base64url 往返 ───────────────────────────────────────────────────────
const bytes = new Uint8Array([0, 1, 250, 251, 252, 253, 254, 255]);
assert.deepEqual([...base64UrlToBytes(bytesToBase64Url(bytes))], [...bytes]);
assert.equal(bytesToBase64Url(bytes).includes('='), false, '输出不带填充');
assert.equal(bytesToBase64Url(bytes).includes('+'), false, '输出不含 +');
assert.equal(bytesToBase64Url(bytes).includes('/'), false, '输出不含 /');

console.log('全部通过');

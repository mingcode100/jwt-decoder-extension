// 纯函数库：浏览器 popup 与 Node 测试共用，无任何 DOM 依赖。

const SEGMENT_RE = /^[A-Za-z0-9_-]*$/;
const TOKEN_RE = /(?:[A-Za-z0-9_-]{10,}\.){2}[A-Za-z0-9_-]*/g;

const TIME_KEYS = new Set([
  'exp', 'iat', 'nbf', 'auth_time', 'iat_ms', 'exp_ms',
  'created_at', 'updated_at', 'issued_at', 'expires_at', 'not_before',
]);

/** base64url -> Uint8Array */
export function base64UrlToBytes(segment) {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const HMAC_HASHES = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' };

/**
 * 用密钥本地校验 HMAC 签名。
 * 返回 { ok, verified, alg, error }：verified 为 true/false 表示签名是否匹配；
 * 非 HMAC 算法（RS/ES/PS/EdDSA）或无签名时 verified 为 null，附 error 说明。
 */
export async function verifyHmac(token, secret) {
  const parts = String(token ?? '').trim().split('.');
  if (parts.length !== 3) return { ok: false, verified: null, alg: null, error: 'JWT 应为 3 段' };

  const header = decodeSegment(parts[0]);
  if (!header.ok) return { ok: false, verified: null, alg: null, error: 'header 无法解析' };

  const alg = header.json.alg;
  const hash = HMAC_HASHES[alg];
  if (!hash) {
    return {
      ok: false, verified: null, alg,
      error: alg === 'none' ? 'alg=none，未签名' : `${alg || '未知算法'} 需公钥，本地不支持`,
    };
  }
  if (!parts[2]) return { ok: false, verified: null, alg, error: '缺少签名段' };

  try {
    const key = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(String(secret ?? '')),
      { name: 'HMAC', hash }, false, ['sign'],
    );
    const mac = new Uint8Array(
      await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${parts[0]}.${parts[1]}`)),
    );
    const expected = base64UrlToBytes(parts[2]);
    let diff = mac.length ^ expected.length;
    for (let i = 0; i < mac.length && i < expected.length; i += 1) diff |= mac[i] ^ expected[i];
    return { ok: true, verified: diff === 0, alg, error: null };
  } catch (error) {
    return { ok: false, verified: null, alg, error: `校验出错：${error.message}` };
  }
}

export function bytesToText(bytes) {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

/**
 * 解一段 JWT：返回 { ok, json, text, error }。
 * 失败时保留 text（若已解出可读文本），方便界面展示原始内容。
 */
export function decodeSegment(segment) {
  if (typeof segment !== 'string' || segment.length === 0) {
    return { ok: false, json: null, text: '', error: '该段为空' };
  }
  if (!SEGMENT_RE.test(segment)) {
    return { ok: false, json: null, text: '', error: '不是合法的 base64url' };
  }
  let text;
  try {
    text = bytesToText(base64UrlToBytes(segment));
  } catch {
    return { ok: false, json: null, text: '', error: 'base64url 解码失败' };
  }
  try {
    const json = JSON.parse(text);
    if (json === null || typeof json !== 'object' || Array.isArray(json)) {
      return { ok: false, json: null, text, error: '不是 JSON 对象' };
    }
    return { ok: true, json, text, error: null };
  } catch {
    return { ok: false, json: null, text, error: '不是合法 JSON' };
  }
}

/** 判断字符串是否为可解析的 JWT（header 带 alg，两段都能解成 JSON 对象）。 */
export function isJwt(candidate) {
  const parts = candidate.split('.');
  if (parts.length !== 3) return false;
  const header = decodeSegment(parts[0]);
  if (!header.ok || typeof header.json.alg !== 'string') return false;
  return decodeSegment(parts[1]).ok;
}

/** 从任意文本（接口响应、日志、curl 命令等）里挑出所有 JWT，按出现顺序去重。 */
export function extractTokens(text) {
  const source = String(text ?? '');
  const found = [];
  const seen = new Set();
  for (const match of source.matchAll(TOKEN_RE)) {
    const token = match[0];
    if (seen.has(token) || !isJwt(token)) continue;
    seen.add(token);
    found.push(token);
  }
  return found;
}

/**
 * 解析整个令牌。
 * ok=false 时只给 error；ok=true 时 header/payload 为 decodeSegment 结果。
 */
export function decodeJwt(input) {
  const token = String(input ?? '').trim().replace(/^Bearer\s+/i, '').replace(/^["']|["']$/g, '');
  if (!token) return { ok: false, token: '', error: '请输入 JWT' };

  const parts = token.split('.');
  if (parts.length === 5) {
    return { ok: false, token, error: '5 段令牌是 JWE（已加密），本地无法解密' };
  }
  if (parts.length !== 3) {
    return { ok: false, token, error: `JWT 应为 3 段，当前 ${parts.length} 段` };
  }

  const header = decodeSegment(parts[0]);
  const payload = decodeSegment(parts[1]);
  let signatureBytes = 0;
  if (parts[2]) {
    try {
      signatureBytes = base64UrlToBytes(parts[2]).length;
    } catch {
      signatureBytes = 0;
    }
  }

  return {
    ok: true,
    token,
    parts,
    header,
    payload,
    signature: parts[2],
    signatureBytes,
    error: null,
  };
}

/** 时间戳（秒或毫秒）-> Date；超出 1900–2100 视为不是时间。 */
export function asDate(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  const ms = Math.abs(value) < 1e11 ? value * 1000 : value;
  if (ms < -2208988800000 || ms > 4102444800000) return null;
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function isTimeClaim(key, value) {
  return TIME_KEYS.has(key) && asDate(value) !== null;
}

const pad = (n) => String(n).padStart(2, '0');

/** 本地时间 'YYYY-MM-DD HH:mm:ss'，timeZone 可传 IANA 时区。 */
export function formatDate(date, timeZone) {
  if (timeZone) {
    const parts = new Intl.DateTimeFormat('sv-SE', {
      timeZone,
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false,
    }).formatToParts(date);
    const map = Object.fromEntries(parts.map((p) => [p.type, p.value]));
    return `${map.year}-${map.month}-${map.day} ${map.hour}:${map.minute}:${map.second}`;
  }
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ` +
    `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** 相对当前时间的粗粒度描述，如 '3 天后'、'12 分钟前'。 */
export function formatRelative(ms) {
  const delta = ms - Date.now();
  const abs = Math.abs(delta);
  const suffix = delta >= 0 ? '后' : '前';
  const units = [
    [365 * 864e5, '年'],
    [30 * 864e5, '个月'],
    [864e5, '天'],
    [36e5, '小时'],
    [6e4, '分钟'],
    [1e3, '秒'],
  ];
  for (const [size, label] of units) {
    if (abs >= size) return `${Math.floor(abs / size)} ${label}${suffix}`;
  }
  return '刚刚';
}

/** 令牌有效期状态：expired / notyet / valid / unknown。 */
export function tokenStatus(payload, now = Date.now()) {
  if (!payload || typeof payload !== 'object') return { state: 'unknown', exp: null, nbf: null };
  const exp = asDate(payload.exp);
  const nbf = asDate(payload.nbf);
  if (exp && exp.getTime() <= now) return { state: 'expired', exp, nbf };
  if (nbf && nbf.getTime() > now) return { state: 'notyet', exp, nbf };
  if (exp || nbf) return { state: 'valid', exp, nbf };
  return { state: 'unknown', exp: null, nbf: null };
}

/** 用于在多个令牌之间区分身份的一句话摘要。 */
export function summarize(payload) {
  if (!payload || typeof payload !== 'object') return '';
  const pick = (keys) => {
    for (const key of keys) {
      const value = payload[key];
      if (typeof value === 'string' && value) return value;
      if (typeof value === 'number') return String(value);
    }
    return '';
  };
  const subject = pick(['sub', 'user_id', 'uid', 'userId', 'id', 'email', 'name']);
  const issuer = pick(['iss', 'issuer', 'aud']);
  if (subject && issuer) return `${subject} · ${issuer}`;
  return subject || issuer || '';
}

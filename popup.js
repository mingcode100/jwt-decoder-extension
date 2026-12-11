import {
  decodeJwt,
  extractTokens,
  formatDate,
  formatRelative,
  isTimeClaim,
  summarize,
  tokenStatus,
  verifyHmac,
  asDate,
} from './jwt.js';

const CLAIM_HINTS = {
  iss: '签发方', sub: '主体（通常是用户 ID）', aud: '受众', exp: '过期时间',
  nbf: '生效时间', iat: '签发时间', jti: '令牌 ID', scope: '权限范围',
  azp: '被授权方', typ: '类型', alg: '签名算法', kid: '密钥 ID',
  nonce: '随机数，防重放', email: '邮箱', name: '名称', roles: '角色',
  permissions: '权限', sid: '会话 ID', at_hash: 'access token 摘要',
};

const $ = (id) => document.getElementById(id);
const els = {
  input: $('input'), paste: $('paste'), scan: $('scan'), clear: $('clear'),
  composer: $('composer'), composerText: $('composer-text'), edit: $('edit'),
  list: $('token-list'), error: $('error'), result: $('result'),
  status: $('status'), headerJson: $('header-json'), headerMeta: $('header-meta'),
  toggleHeader: $('toggle-header'),
  claimsBody: document.querySelector('#claims tbody'), claims: $('claims'),
  payloadJson: $('payload-json'), toggleView: $('toggle-view'),
  signature: $('signature'), sigMeta: $('sig-meta'), sigVerdict: $('sig-verdict'),
  signatureBody: $('signature-body'), toggleSignature: $('toggle-signature'),
  secret: $('secret'), verify: $('verify'), verifyResult: $('verify-result'),
};

const state = { tokens: [], active: -1, view: 'table' };

function showError(message) {
  els.error.textContent = message;
  els.error.hidden = !message;
}

// 折叠块：点标题栏的按钮展开 / 收起
function setFold(toggle, body, open) {
  body.hidden = !open;
  toggle.textContent = open ? '收起' : '展开';
  toggle.setAttribute('aria-expanded', String(open));
}

// 解析成功后输入区收成一行摘要；没解析出令牌时恢复编辑
function setComposer(collapsed) {
  els.composer.classList.toggle('collapsed', collapsed);
  if (collapsed) els.composerText.textContent = els.input.value.trim();
}

function badge(text, kind = '') {
  const span = document.createElement('span');
  span.className = `badge ${kind}`.trim();
  span.textContent = text;
  return span;
}

function setTokens(tokens) {
  state.tokens = tokens;
  state.active = tokens.length ? 0 : -1;
  renderList();
  renderActive();
}

function renderList() {
  els.list.textContent = '';
  els.list.hidden = state.tokens.length < 2;
  state.tokens.forEach((token, index) => {
    const item = document.createElement('li');
    const button = document.createElement('button');
    button.type = 'button';
    button.setAttribute('aria-pressed', String(index === state.active));
    const { payload } = decodeJwt(token);
    const label = summarize(payload.json) || `${token.slice(0, 12)}…`;
    button.textContent = label;
    button.title = token;
    button.addEventListener('click', () => {
      state.active = index;
      renderList();
      renderActive();
    });
    item.append(button);
    els.list.append(item);
  });
}

function renderValue(value) {
  if (value === null) return 'null';
  if (typeof value === 'string') return value;
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function renderClaims(payload) {
  els.claimsBody.textContent = '';
  for (const [key, value] of Object.entries(payload)) {
    const row = document.createElement('tr');
    const name = document.createElement('th');
    name.textContent = key;
    if (CLAIM_HINTS[key]) name.title = CLAIM_HINTS[key];

    const cell = document.createElement('td');
    cell.className = 'value';
    cell.append(renderValue(value));

    // 时间声明：值下面跟一行相对时间 + 绝对时间，不另开一列，避免挤压取值列
    if (isTimeClaim(key, value)) {
      const date = asDate(value);
      const note = document.createElement('span');
      note.className = 'note';
      const rel = document.createElement('span');
      rel.className = 'rel';
      rel.textContent = formatRelative(date.getTime());
      const abs = document.createElement('span');
      abs.className = 'abs';
      abs.textContent = formatDate(date);
      note.append(rel, abs);
      cell.append(note);
    }

    row.append(name, cell);
    els.claimsBody.append(row);
  }
}

function renderStatus(decoded) {
  els.status.textContent = '';
  // 压成一行：有效期最要紧，排最前；其余按算法、签名、签发方排
  const { state: validity, exp } = tokenStatus(decoded.payload.json);
  if (validity === 'expired') {
    els.status.append(badge(`已过期 ${formatRelative(exp.getTime())}`, 'bad'));
  } else if (validity === 'notyet') {
    els.status.append(badge('尚未生效', 'warn'));
  } else if (validity === 'valid') {
    els.status.append(badge(`有效，${formatRelative(exp ? exp.getTime() : Date.now())}过期`, 'ok'));
  }

  const alg = decoded.header.json?.alg;
  if (alg) els.status.append(badge(alg));
  if (decoded.signatureBytes) els.status.append(badge(`签名 ${decoded.signatureBytes} 字节`));
  else els.status.append(badge('未签名', 'warn'));
  if (decoded.payload.json?.iss) els.status.append(badge(String(decoded.payload.json.iss), 'plain'));
}

function renderActive() {
  els.verifyResult.hidden = true;
  els.sigVerdict.textContent = '';
  els.sigVerdict.className = 'verdict';
  if (state.active < 0) {
    els.result.hidden = true;
    setComposer(false);
    return;
  }
  const token = state.tokens[state.active];
  const decoded = decodeJwt(token);
  if (!decoded.ok) {
    els.result.hidden = true;
    showError(decoded.error);
    setComposer(false);
    return;
  }
  showError('');
  els.result.hidden = false;
  setComposer(true);

  renderStatus(decoded);

  els.headerJson.textContent = decoded.header.ok
    ? JSON.stringify(decoded.header.json, null, 2)
    : decoded.header.text || decoded.header.error;
  const headerKeys = decoded.header.ok ? Object.keys(decoded.header.json) : [];
  els.headerMeta.textContent = headerKeys.length ? headerKeys.join(' · ') : '';

  if (decoded.payload.ok) {
    els.payloadJson.textContent = JSON.stringify(decoded.payload.json, null, 2);
    renderClaims(decoded.payload.json);
    els.toggleView.hidden = false;
  } else {
    els.payloadJson.textContent = decoded.payload.text || decoded.payload.error;
    els.toggleView.hidden = true;
    state.view = 'json';
  }
  applyView();

  els.signature.textContent = decoded.signature || '（空）';
  els.sigMeta.textContent = decoded.signature ? `${decoded.signature.length} 字符` : '';
}

function applyView() {
  const table = state.view === 'table';
  els.claims.hidden = !table;
  els.payloadJson.hidden = table;
  els.toggleView.textContent = table ? 'JSON' : '表格';
}

function parseInput(text) {
  const tokens = extractTokens(text);
  if (!tokens.length) {
    setTokens([]);
    const trimmed = text.trim();
    // 形似令牌但抽不出 JWT（如 5 段的 JWE）：给出确切原因而不是笼统的“未找到”
    const direct = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*){2,4}$/.test(trimmed)
      ? decodeJwt(trimmed)
      : null;
    showError(!trimmed ? '' : direct?.error ?? '未找到 JWT');
    return;
  }
  setTokens(tokens);
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const helper = document.createElement('textarea');
    helper.value = text;
    document.body.append(helper);
    helper.select();
    document.execCommand('copy');
    helper.remove();
  }
  const original = button.textContent;
  button.textContent = '已复制';
  setTimeout(() => { button.textContent = original; }, 1200);
}

async function scanPage() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) {
    showError('没有可扫描的标签页');
    return;
  }
  let text = '';
  try {
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => {
        const dump = (store) => {
          const out = [];
          for (let i = 0; i < store.length; i += 1) {
            const key = store.key(i);
            out.push(`${key}=${store.getItem(key)}`);
          }
          return out.join('\n');
        };
        return [
          location.href,
          document.body?.innerText ?? '',
          dump(window.localStorage),
          dump(window.sessionStorage),
        ].join('\n');
      },
    });
    text = result?.result ?? '';
  } catch (error) {
    showError(`无法读取该页面：${error.message}`);
    return;
  }
  const tokens = extractTokens(text);
  if (!tokens.length) {
    showError('页面内容、localStorage、sessionStorage 中都没找到 JWT');
    return;
  }
  els.input.value = tokens.join('\n');
  setTokens(tokens);
}

async function runVerify() {
  if (state.active < 0) return;
  const result = await verifyHmac(state.tokens[state.active], els.secret.value);
  els.verifyResult.hidden = false;
  // 校验结论同时写进折叠着的标题栏，收起状态也能一眼看到
  els.sigVerdict.className = 'verdict';
  if (result.verified === true) {
    els.verifyResult.className = 'verify-result ok';
    els.verifyResult.textContent = `${result.alg} 签名有效`;
    els.sigVerdict.classList.add('ok');
    els.sigVerdict.textContent = '签名有效';
  } else if (result.verified === false) {
    els.verifyResult.className = 'verify-result bad';
    els.verifyResult.textContent = `${result.alg} 签名不匹配，密钥不对或令牌被改动`;
    els.sigVerdict.classList.add('bad');
    els.sigVerdict.textContent = '签名不匹配';
  } else {
    els.verifyResult.className = 'verify-result warn';
    els.verifyResult.textContent = result.error;
    els.sigVerdict.classList.add('warn');
    els.sigVerdict.textContent = '未校验';
  }
}

function bind() {
  els.input.addEventListener('input', () => parseInput(els.input.value));

  els.paste.addEventListener('click', async () => {
    const text = await navigator.clipboard.readText();
    els.input.value = text;
    parseInput(text);
  });

  els.clear.addEventListener('click', () => {
    els.input.value = '';
    els.secret.value = '';
    parseInput('');
  });

  els.scan.addEventListener('click', scanPage);

  els.edit.addEventListener('click', () => {
    setComposer(false);
    els.input.focus();
    els.input.select();
  });

  els.toggleHeader.addEventListener('click', () => {
    setFold(els.toggleHeader, els.headerJson, els.headerJson.hidden);
  });

  els.toggleSignature.addEventListener('click', () => {
    setFold(els.toggleSignature, els.signatureBody, els.signatureBody.hidden);
    if (!els.signatureBody.hidden) els.secret.focus();
  });

  els.toggleView.addEventListener('click', () => {
    state.view = state.view === 'table' ? 'json' : 'table';
    applyView();
  });

  els.verify.addEventListener('click', runVerify);
  els.secret.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') runVerify();
  });

  document.querySelectorAll('[data-copy]').forEach((button) => {
    button.addEventListener('click', () => {
      const target = { header: els.headerJson, payload: els.payloadJson, signature: els.signature }[
        button.dataset.copy
      ];
      copyText(target.textContent, button);
    });
  });
}

async function consumePending() {
  const { pendingText } = await chrome.storage.session.get('pendingText');
  if (!pendingText) return false;
  await chrome.storage.session.remove('pendingText');
  chrome.action.setBadgeText({ text: '' });
  els.input.value = pendingText;
  parseInput(pendingText);
  return true;
}

bind();
consumePending().then((handled) => {
  if (!handled) parseInput(els.input.value);
});

// 用本机 Chrome 以真实扩展方式加载并驱动 popup，验证界面行为。
// 用法：node tools/verify-popup.mjs   （需要已安装 Chrome）
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { bytesToBase64Url } from '../jwt.js';
import { setTimeout as sleep } from 'node:timers/promises';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const HOME = process.env.USERPROFILE ?? process.env.HOME ?? '';

// 正式版 Chrome 会忽略 --load-extension（"not allowed in Google Chrome"），
// 所以优先用 Chromium（Playwright 自带或本机安装），最后才回退到 Chrome。
const CANDIDATES = [
  process.env.CHROME_PATH,
  ...[1208, 1228, 1234, 1248].map((v) => `${HOME}/AppData/Local/ms-playwright/chromium-${v}/chrome-win64/chrome.exe`),
  `${HOME}/AppData/Local/ms-playwright/chromium-1248/chrome-win64/chrome.exe`,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
].filter(Boolean);
const CHROME = CANDIDATES.find((p) => existsSync(p));
if (!CHROME) {
  console.error('未找到可用的 Chromium/Chrome，可用 CHROME_PATH 指定');
  process.exit(2);
}

const PORT = 9333;
const profile = mkdtempSync(join(tmpdir(), 'jwt-ext-'));
console.log('浏览器：', CHROME);
const chrome = spawn(CHROME, [
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${profile}`,
  `--disable-extensions-except=${ROOT}`,
  `--load-extension=${ROOT}`,
  '--headless=new',
  '--no-first-run',
  '--no-default-browser-check',
  'about:blank',
], { stdio: 'ignore' });

async function getJson(path, method = 'GET') {
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}${path}`, { method });
      if (res.ok) return await res.json();
    } catch { /* 还没起来 */ }
    await sleep(250);
  }
  throw new Error(`CDP 无响应：${path}`);
}

class Session {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.ws.addEventListener('message', (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve: ok, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else ok(msg.result);
      }
    });
  }

  async ready() {
    if (this.ws.readyState === WebSocket.OPEN) return;
    await new Promise((ok, fail) => {
      this.ws.addEventListener('open', ok, { once: true });
      this.ws.addEventListener('error', fail, { once: true });
    });
  }

  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((ok, fail) => {
      this.pending.set(id, { resolve: ok, reject: fail });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression, awaitPromise: true, returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.exception?.description ?? res.exceptionDetails.text);
    }
    return res.result.value;
  }

  close() { this.ws.close(); }
}

let exitCode = 0;
try {
  // 等 service worker 注册，拿到扩展 ID
  let worker;
  for (let i = 0; i < 60 && !worker; i += 1) {
    worker = (await getJson('/json/list'))
      .find((t) => t.type === 'service_worker' && t.url.endsWith('background.js'));
    if (!worker) await sleep(250);
  }
  assert.ok(worker, 'service worker 未注册，扩展没加载成功');
  const extensionId = new URL(worker.url).host;
  console.log('扩展已加载：', extensionId);

  // 扩展页必须经浏览器级会话创建（等价于地址栏输入），页面级 navigate 会被拒
  const browser = new Session((await getJson('/json/version')).webSocketDebuggerUrl);
  await browser.ready();
  const { targetId } = await browser.send('Target.createTarget', {
    url: `chrome-extension://${extensionId}/popup.html`,
  });
  let pageTarget;
  for (let i = 0; i < 40 && !pageTarget; i += 1) {
    pageTarget = (await getJson('/json/list'))
      .find((t) => t.type === 'page' && t.id === targetId);
    if (!pageTarget) await sleep(250);
  }
  assert.ok(pageTarget, 'popup 页面没打开');

  const page = new Session(pageTarget.webSocketDebuggerUrl);
  await page.ready();
  await page.send('Page.enable');
  await page.send('Runtime.enable');
  await page.send('Emulation.setDeviceMetricsOverride', {
    width: 460, height: 600, deviceScaleFactor: 2, mobile: false,
  });

  const errors = [];
  page.ws.addEventListener('message', (event) => {
    const msg = JSON.parse(event.data);
    if (msg.method === 'Runtime.exceptionThrown') {
      errors.push(msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text);
    }
  });

  let ready = '';
  for (let i = 0; i < 40; i += 1) {
    try {
      ready = await page.eval(`document.readyState + '|' + typeof document.getElementById('input')`);
      if (ready === 'complete|object') break;
    } catch { /* 页面还在加载 */ }
    await sleep(250);
  }
  assert.equal(ready, 'complete|object', `popup 没加载好：${ready}`);

  // 在 Node 侧造令牌：弹出页在无头模式下 crypto.subtle 不可用
  const enc = (o) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(o)));
  async function makeToken(payload, secret = 's3cret', alg = 'HS256') {
    const hash = alg === 'HS512' ? 'SHA-512' : 'SHA-256';
    const data = `${enc({ alg, typ: 'JWT', kid: 'k1' })}.${enc(payload)}`;
    const key = await webcrypto.subtle.importKey(
      'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash }, false, ['sign'],
    );
    const mac = new Uint8Array(await webcrypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
    return `${data}.${bytesToBase64Url(mac)}`;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const token = await makeToken({
    iss: 'https://auth.example.com', sub: 'user_42', aud: 'web',
    exp: nowSec + 3600, iat: nowSec - 60, scope: 'read:all', name: '张三',
  });
  const expiredToken = await makeToken({ sub: 'old', exp: nowSec - 7200 }, 'other');
  assert.match(token, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

  // 1. 粘贴整段 curl 文本，自动抽取令牌
  const where = await page.eval(`location.href + '|' + document.readyState + '|' + document.body.innerHTML.slice(0, 120)`);
  assert.match(where, /^chrome-extension:\/\/.+\/popup\.html\|/, `当前页面不是 popup：${where}`);
  await page.eval(`(() => {
    const el = document.getElementById('input');
    el.value = 'curl -H "Authorization: Bearer ${token}" https://api.example.com/v1/me';
    el.dispatchEvent(new Event('input'));
  })()`);
  await sleep(150);

  const view = await page.eval(`({
    hidden: document.getElementById('result').hidden,
    error: document.getElementById('error').hidden ? null : document.getElementById('error').textContent,
    header: document.getElementById('header-json').textContent,
    rows: [...document.querySelectorAll('#claims tbody tr')].map((r) => ({
      key: r.querySelector('th').textContent,
      value: r.querySelector('.value').firstChild.textContent,
      rel: r.querySelector('.note .rel')?.textContent ?? '',
      abs: r.querySelector('.note .abs')?.textContent ?? '',
    })),
    badges: [...document.querySelectorAll('#status .badge')].map((b) => b.textContent),
    sig: document.getElementById('signature').textContent,
    sigMeta: document.getElementById('sig-meta').textContent,
  })`);

  assert.equal(view.hidden, false, '结果面板应显示');
  assert.equal(view.error, null);
  assert.match(view.header, /"alg": "HS256"/);
  assert.deepEqual(view.rows.map((r) => r.key), ['iss', 'sub', 'aud', 'exp', 'iat', 'scope', 'name']);
  assert.equal(view.rows.find((r) => r.key === 'name').value, '张三', '中文应正常解码');
  assert.equal(view.rows.find((r) => r.key === 'sub').value, 'user_42');
  assert.match(view.rows.find((r) => r.key === 'exp').rel, /(分钟后|小时后)/);
  assert.match(view.rows.find((r) => r.key === 'exp').abs, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.equal(view.rows.find((r) => r.key === 'scope').rel, '', '非时间声明不加备注');
  assert.equal(view.rows.find((r) => r.key === 'scope').abs, '');
  assert.ok(view.badges.includes('HS256'));
  assert.ok(view.badges.some((b) => b.startsWith('有效')), `状态徽标异常：${view.badges}`);
  assert.equal(view.sig, token.split('.')[2]);
  assert.equal(view.sigMeta, `${token.split('.')[2].length} 字符`);
  console.log('✓ 粘贴解析、时间声明、状态徽标');

  // 1b. 折叠：解析成功后输入区收成一行，Header 与签名默认收起，Payload 拿到可视区
  const fold = await page.eval(`(() => {
    const box = (sel) => document.querySelector(sel).getBoundingClientRect();
    const composer = document.getElementById('composer');
    const composerBox = box('#composer');
    const claimsBox = box('#claims');
    const row = box('#claims tbody tr');
    return {
      collapsed: composer.classList.contains('collapsed'),
      textareaShown: getComputedStyle(document.getElementById('input')).display !== 'none',
      headerHidden: document.getElementById('header-json').hidden,
      sigHidden: document.getElementById('signature-body').hidden,
      headerMeta: document.getElementById('header-meta').textContent,
      composerH: composerBox.height,
      claimsTop: claimsBox.top,
      // Payload 表格在视口内完整可见的高度
      visibleRows: Math.floor((innerHeight - claimsBox.top) / row.height),
    };
  })()`);
  assert.equal(fold.collapsed, true, '解析成功后输入区应收起');
  assert.equal(fold.textareaShown, false, '收起后不应再显示 textarea');
  assert.equal(fold.headerHidden, true, 'Header 默认收起');
  assert.equal(fold.sigHidden, true, '签名默认收起');
  assert.equal(fold.headerMeta, 'alg · typ · kid');
  assert.ok(fold.composerH <= 44, `输入区收起后仍占 ${fold.composerH}px`);
  assert.ok(fold.claimsTop <= 200, `Payload 顶部在 ${fold.claimsTop}px，被上面挤占太多`);
  assert.ok(fold.visibleRows >= 7, `Payload 首屏只放得下 ${fold.visibleRows} 行`);

  const unfolded = await page.eval(`(() => {
    document.getElementById('toggle-header').click();
    document.getElementById('toggle-signature').click();
    document.getElementById('edit').click();
    return {
      headerHidden: document.getElementById('header-json').hidden,
      sigHidden: document.getElementById('signature-body').hidden,
      headerLabel: document.getElementById('toggle-header').textContent,
      collapsed: document.getElementById('composer').classList.contains('collapsed'),
    };
  })()`);
  assert.equal(unfolded.headerHidden, false, '点展开后 Header 应显示');
  assert.equal(unfolded.sigHidden, false, '点展开后签名区应显示');
  assert.equal(unfolded.headerLabel, '收起');
  assert.equal(unfolded.collapsed, false, '点编辑后输入区应展开');
  await page.eval(`(() => {
    document.getElementById('toggle-header').click();
    document.getElementById('toggle-signature').click();
    document.getElementById('input').dispatchEvent(new Event('input'));
  })()`);
  console.log('✓ 折叠省空间：Payload 首屏可放', fold.visibleRows, '行');

  // 2. 表格 / JSON 视图切换
  const toggled = await page.eval(`(() => {
    document.getElementById('toggle-view').click();
    return {
      claimsHidden: document.getElementById('claims').hidden,
      jsonHidden: document.getElementById('payload-json').hidden,
      json: document.getElementById('payload-json').textContent,
      label: document.getElementById('toggle-view').textContent,
    };
  })()`);
  assert.equal(toggled.claimsHidden, true);
  assert.equal(toggled.jsonHidden, false);
  assert.match(toggled.json, /"sub": "user_42"/);
  assert.equal(toggled.label, '表格');
  await page.eval(`document.getElementById('toggle-view').click()`);
  console.log('✓ 表格 / JSON 切换');

  // 3. 签名校验：正确密钥、错误密钥
  const verify = async (secret) => page.eval(`(async () => {
    document.getElementById('secret').value = ${JSON.stringify(secret)};
    document.getElementById('verify').click();
    await new Promise((r) => setTimeout(r, 200));
    const el = document.getElementById('verify-result');
    return { hidden: el.hidden, cls: el.className, text: el.textContent };
  })()`);
  const good = await verify('s3cret');
  assert.equal(good.hidden, false);
  assert.equal(good.cls, 'verify-result ok');
  assert.match(good.text, /签名有效/);
  // 校验结论要写进折叠标题栏，收起时也看得到
  const verdict = await page.eval(`(() => {
    const el = document.getElementById('sig-verdict');
    return { cls: el.className, text: el.textContent };
  })()`);
  assert.equal(verdict.cls, 'verdict ok');
  assert.equal(verdict.text, '签名有效');
  const bad = await verify('wrong-secret');
  assert.equal(bad.cls, 'verify-result bad');
  assert.match(bad.text, /签名不匹配/);
  assert.equal(
    await page.eval(`document.getElementById('sig-verdict').textContent`),
    '签名不匹配',
  );
  console.log('✓ HS256 签名校验（正确 / 错误密钥）');

  // 4. 过期令牌
  const expired = await page.eval(`(() => {
    const el = document.getElementById('input');
    el.value = ${JSON.stringify(expiredToken)};
    el.dispatchEvent(new Event('input'));
    return [...document.querySelectorAll('#status .badge')].map((b) => b.textContent);
  })()`);
  assert.ok(expired.some((b) => b.startsWith('已过期')), `应标记过期：${expired}`);
  console.log('✓ 过期状态');

  // 5. 多令牌切换 + 错误提示
  const multi = await page.eval(`(() => {
    const el = document.getElementById('input');
    el.value = ${JSON.stringify(`${token}\n${expiredToken}`)};
    el.dispatchEvent(new Event('input'));
    const buttons = [...document.querySelectorAll('#token-list button')];
    const first = buttons[0].textContent;
    buttons[1].click();
    return {
      count: buttons.length,
      hidden: document.getElementById('token-list').hidden,
      first,
      active: document.querySelector('#token-list button[aria-pressed="true"]').textContent,
      badges: [...document.querySelectorAll('#status .badge')].map((b) => b.textContent),
    };
  })()`);
  assert.equal(multi.count, 2);
  assert.equal(multi.hidden, false);
  assert.match(multi.first, /user_42/);
  assert.match(multi.active, /old/);
  assert.ok(multi.badges.some((b) => b.startsWith('已过期')));

  const empty = await page.eval(`(() => {
    const el = document.getElementById('input');
    el.value = 'hello world';
    el.dispatchEvent(new Event('input'));
    return {
      error: document.getElementById('error').textContent,
      resultHidden: document.getElementById('result').hidden,
    };
  })()`);
  assert.equal(empty.error, '未找到 JWT');
  assert.equal(empty.resultHidden, true);

  const jwe = await page.eval(`(() => {
    const el = document.getElementById('input');
    el.value = 'a.b.c.d.e';
    el.dispatchEvent(new Event('input'));
    return document.getElementById('error').textContent;
  })()`);
  assert.match(jwe, /JWE/);
  console.log('✓ 多令牌切换与错误提示');

  // 6. 截图留档
  await page.eval(`(() => {
    const el = document.getElementById('input');
    el.value = ${JSON.stringify(token)};
    el.dispatchEvent(new Event('input'));
    document.getElementById('secret').value = 's3cret';
  })()`);
  await verify('s3cret');
  await sleep(200);
  const shot = await page.send('Page.captureScreenshot', { format: 'png' });
  const shotPath = join(ROOT, 'screenshot.png');
  writeFileSync(shotPath, Buffer.from(shot.data, 'base64'));
  console.log('✓ 截图：', shotPath);

  // 7. 布局：不得出现横向滚动
  const layout = await page.eval(`(() => {
    const vw = document.documentElement.clientWidth;
    const overflow = [...document.querySelectorAll('*')]
      .filter((n) => { const r = n.getBoundingClientRect(); return r.right > vw + 0.5 || r.left < -0.5; })
      .map((n) => n.tagName.toLowerCase() + (n.id ? '#' + n.id : ''));
    return { vw, scrollW: document.documentElement.scrollWidth, overflow };
  })()`);
  assert.equal(layout.scrollW, layout.vw, `出现横向滚动：${layout.scrollW} > ${layout.vw}`);
  assert.deepEqual(layout.overflow, [], `元素超出视口：${layout.overflow.join(', ')}`);
  console.log('✓ 无横向溢出');

  assert.deepEqual(errors, [], `页面抛出了异常：${errors.join('\n')}`);
  console.log('✓ 无运行时异常');

  page.close();
} catch (error) {
  console.error('✗ 验证失败：', error.message);
  exitCode = 1;
} finally {
  chrome.kill();
  await sleep(300);
  try { rmSync(profile, { recursive: true, force: true }); } catch { /* 忽略 */ }
}
process.exit(exitCode);

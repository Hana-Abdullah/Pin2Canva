'use strict';

/**
 * Local Verification Suite for Pin2Canva (Google Apps Script)
 *
 * NOTE: This script is NOT part of the Apps Script deployment. It runs locally in Node.js
 * with faithful mocks of Apps Script services (PropertiesService, LockService, UrlFetchApp,
 * Utilities, Session, HtmlService, ScriptApp, Logger) to verify backend logic, OAuth/PKCE,
 * token rotation, sharded storage, transfer orchestration, duplicate protection, HTML/JS
 * cross-references, and syntax BEFORE deploying with real Pinterest & Canva credentials.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');
const assert = require('assert');

const ROOT = path.resolve(__dirname, '..');
const GS_FILES = ['Storage.gs', 'Pinterest.gs', 'Canva.gs', 'Transfer.gs', 'Code.gs'];

function createGasHarness(fetchHandler) {
  const store = new Map();
  const logs = [];
  let sleepCalls = [];
  let lockHeld = false;
  let activeEmail = 'owner@example.com';

  const makeProps = () => ({
    getProperty(k) { return store.has(k) ? store.get(k) : null; },
    setProperty(k, v) {
      const byteLen = Buffer.byteLength(String(v), 'utf8');
      if (byteLen > 9216) throw new Error(`ScriptProperty "${k}" exceeded 9KB (${byteLen}B)`);
      store.set(k, String(v));
    },
    setProperties(obj, deleteOthers) {
      if (deleteOthers) store.clear();
      for (const [k, v] of Object.entries(obj)) {
        this.setProperty(k, v);
      }
    },
    deleteProperty(k) { store.delete(k); },
    getProperties() {
      const out = {};
      for (const [k, v] of store.entries()) out[k] = v;
      return out;
    }
  });

  const toSignedBytes = (buf) => Array.from(buf).map((b) => (b > 127 ? b - 256 : b));
  const fromSignedBytes = (arr) => Buffer.from(arr.map((b) => (b < 0 ? b + 256 : b)));

  const sandbox = {
    console,
    Date,
    Math,
    JSON,
    Object,
    Array,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    parseInt,
    parseFloat,
    isNaN,
    encodeURIComponent,
    decodeURIComponent,
    setTimeout,
    PropertiesService: {
      getScriptProperties: makeProps
    },
    LockService: {
      getScriptLock: () => ({
        tryLock() {
          if (lockHeld) return false;
          lockHeld = true;
          return true;
        },
        releaseLock() { lockHeld = false; }
      })
    },
    Utilities: {
      Charset: { UTF_8: 'UTF_8', ASCII: 'ASCII' },
      DigestAlgorithm: { SHA_256: 'SHA_256' },
      getUuid: () => crypto.randomUUID(),
      sleep: (ms) => { sleepCalls.push(ms); },
      computeDigest(alg, input) {
        const hash = crypto.createHash('sha256').update(String(input), 'utf8').digest();
        return toSignedBytes(hash);
      },
      base64Encode(input) {
        const buf = Array.isArray(input) ? fromSignedBytes(input) : Buffer.from(String(input), 'utf8');
        return buf.toString('base64');
      },
      base64EncodeWebSafe(input) {
        const buf = Array.isArray(input) ? fromSignedBytes(input) : Buffer.from(String(input), 'utf8');
        return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
      },
      newBlob(str) {
        const buf = Buffer.from(String(str), 'utf8');
        return { getBytes: () => toSignedBytes(buf), getContentType: () => 'text/plain' };
      }
    },
    Logger: {
      log(msg) { logs.push(String(msg)); }
    },
    Session: {
      getActiveUser: () => ({ getEmail: () => activeEmail }),
      getEffectiveUser: () => ({ getEmail: () => 'owner@example.com' })
    },
    ScriptApp: {
      getService: () => ({ getUrl: () => 'https://script.google.com/macros/s/AKfycbTestDeploy/exec' })
    },
    HtmlService: {
      XFrameOptionsMode: { DEFAULT: 'DEFAULT' },
      createTemplateFromFile(name) {
        const content = fs.readFileSync(path.join(ROOT, name + '.html'), 'utf8');
        return {
          evaluate() {
            const tpl = this;
            return {
              _title: '',
              _content: content,
              _tpl: tpl,
              setTitle(t) { this._title = t; return this; },
              setXFrameOptionsMode() { return this; },
              addMetaTag() { return this; },
              getContent() { return this._content; }
            };
          }
        };
      },
      createHtmlOutput(html) {
        return {
          _html: html,
          _title: '',
          setTitle(t) { this._title = t; return this; },
          getContent() { return this._html; }
        };
      },
      createHtmlOutputFromFile(name) {
        const content = fs.readFileSync(path.join(ROOT, name + '.html'), 'utf8');
        return { getContent: () => content };
      }
    },
    UrlFetchApp: {
      fetch(url, params) {
        if (!fetchHandler) throw new Error('Unexpected UrlFetchApp.fetch: ' + url);
        const r = fetchHandler(url, params || {});
        return {
          getResponseCode: () => r.status,
          getContentText: () => (typeof r.body === 'string' ? r.body : JSON.stringify(r.body)),
          getAllHeaders: () => r.headers || {},
          getBlob: () => ({
            getContentType: () => (r.headers && r.headers['Content-Type']) || 'image/jpeg',
            getBytes: () => toSignedBytes(r.bytes || Buffer.from('fakejpegbytes'))
          })
        };
      }
    }
  };

  vm.createContext(sandbox);
  for (const file of GS_FILES) {
    const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
    vm.runInContext(src, sandbox, { filename: file });
  }

  return {
    ctx: sandbox,
    store,
    logs,
    sleepCalls,
    setActiveEmail: (e) => { activeEmail = e; }
  };
}

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('  ✓ ' + name);
  } catch (err) {
    console.error('  ✗ ' + name);
    console.error('    ' + err.stack);
    process.exitCode = 1;
  }
}

console.log('\n=== Static & Cross-File Checks ===');

test('All .gs files load cleanly in shared GAS V8 scope', () => {
  const { ctx } = createGasHarness();
  assert.strictEqual(typeof ctx.doGet, 'function');
  assert.strictEqual(typeof ctx.include, 'function');
  assert.strictEqual(typeof ctx.getBootstrapState, 'function');
  assert.strictEqual(typeof ctx.stepTransferJob, 'function');
  assert.strictEqual(typeof ctx.checkConfiguration, 'function');
});

test('appsscript.json is valid JSON restricted to MYSELF', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'appsscript.json'), 'utf8'));
  assert.strictEqual(manifest.runtimeVersion, 'V8');
  assert.strictEqual(manifest.webapp.access, 'MYSELF');
  assert.strictEqual(manifest.webapp.executeAs, 'USER_DEPLOYING');
});

test('JavaScript.html parses cleanly without syntax errors', () => {
  const jsHtml = fs.readFileSync(path.join(ROOT, 'JavaScript.html'), 'utf8');
  const match = jsHtml.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, 'Missing <script> tag in JavaScript.html');
  new vm.Script(match[1], { filename: 'JavaScript.html' });
});

test('Every DOM id referenced in JavaScript.html exists in Index.html', () => {
  const indexHtml = fs.readFileSync(path.join(ROOT, 'Index.html'), 'utf8');
  const jsHtml = fs.readFileSync(path.join(ROOT, 'JavaScript.html'), 'utf8');
  const definedIds = new Set([...indexHtml.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
  const usedIds = [...jsHtml.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]);
  const missing = [...new Set(usedIds.filter((id) => !definedIds.has(id)))];
  assert.deepStrictEqual(missing, [], 'Missing DOM IDs: ' + missing.join(', '));
});

test('Every callServer() endpoint in JavaScript.html exists in Code.gs', () => {
  const { ctx } = createGasHarness();
  const jsHtml = fs.readFileSync(path.join(ROOT, 'JavaScript.html'), 'utf8');
  const calls = [...new Set([...jsHtml.matchAll(/callServer\('([^']+)'/g)].map((m) => m[1]))];
  assert.ok(calls.length >= 10);
  for (const fn of calls) {
    assert.strictEqual(typeof ctx[fn], 'function', `Missing RPC function in Code.gs: ${fn}`);
  }
});

test('Index.html includes Styles and JavaScript via HtmlService tags', () => {
  const indexHtml = fs.readFileSync(path.join(ROOT, 'Index.html'), 'utf8');
  assert.ok(indexHtml.includes("<?!= include('Styles'); ?>"));
  assert.ok(indexHtml.includes("<?!= include('JavaScript'); ?>"));
});

console.log('\n=== Storage, Security & OAuth Tests ===');

test('Secret redaction logger masks tokens, secrets, and auth codes', () => {
  const { ctx, logs } = createGasHarness();
  ctx.logSafe_('INFO', 'Test', 'Auth check', {
    accessToken: 'pina_SUPER_SECRET',
    refresh_token: 'pinr_SECRET',
    clientSecret: 'cnvca_SECRET',
    code: 'auth_code_123',
    nested: { authorization: 'Bearer xyz', safeField: 'hello' }
  });
  const combined = logs.join('\n');
  assert.ok(!combined.includes('pina_SUPER_SECRET'));
  assert.ok(!combined.includes('pinr_SECRET'));
  assert.ok(!combined.includes('cnvca_SECRET'));
  assert.ok(!combined.includes('auth_code_123'));
  assert.ok(!combined.includes('Bearer xyz'));
  assert.ok(combined.includes('hello'));
});

test('PKCE generator conforms to RFC 7636 S256', () => {
  const { ctx } = createGasHarness();
  const pkce = ctx.generatePkcePair_();
  assert.ok(pkce.codeVerifier.length >= 43 && pkce.codeVerifier.length <= 128);
  assert.match(pkce.codeVerifier, /^[A-Za-z0-9\-._~]+$/);
  const expected = crypto.createHash('sha256').update(pkce.codeVerifier, 'ascii').digest('base64url');
  assert.strictEqual(pkce.codeChallenge, expected);
  assert.strictEqual(pkce.codeChallengeMethod, 'S256');
});

test('OAuth state is single-use and rejects replay or invalid state', () => {
  const { ctx } = createGasHarness();
  const st = ctx.storeOAuthState_('canva', { codeVerifier: 'abc123', redirectUri: 'https://example.com/exec' });
  const first = ctx.consumeOAuthState_(st);
  assert.ok(first && first.provider === 'canva' && first.codeVerifier === 'abc123');
  const second = ctx.consumeOAuthState_(st);
  assert.strictEqual(second, null, 'State replay must fail');
  assert.strictEqual(ctx.consumeOAuthState_('forged_state_value_123456'), null);
});

test('Sharded duplicate registry handles > 9KB safely and cleans orphaned shards', () => {
  const { ctx, store } = createGasHarness();
  const big = {};
  for (let i = 0; i < 250; i++) {
    big[`user1:team1::pin_${i}`] = { a: `asset_${i}`, t: 1700000000 + i, b: '123456' };
  }
  ctx.saveDuplicateRegistry_(big);
  const meta = JSON.parse(store.get('DUP_META'));
  assert.ok(meta.shardCount >= 2, 'Expected multiple shards for 250 entries');
  const loaded = ctx.loadDuplicateRegistry_();
  assert.strictEqual(Object.keys(loaded).length, 250);
  assert.strictEqual(loaded['user1:team1::pin_249'].a, 'asset_249');

  // Shrink and confirm orphaned shards are deleted
  ctx.saveDuplicateRegistry_({ 'user1:team1::pin_1': { a: 'asset_1', t: 1700000000, b: '1' } });
  const newMeta = JSON.parse(store.get('DUP_META'));
  assert.strictEqual(newMeta.shardCount, 1);
  assert.strictEqual(store.has('DUP_CHUNK_1'), false);
});

test('doGet enforces OWNER_EMAIL restriction when configured', () => {
  const { ctx, store, setActiveEmail } = createGasHarness();
  store.set('OWNER_EMAIL', 'owner@example.com');
  setActiveEmail('intruder@example.com');
  const res = ctx.doGet({ parameter: {} });
  assert.ok(res.getContent().includes('Private Application'));
});

test('UTF-8 safe buildAssetName_ truncates emoji titles to <= 50 chars', () => {
  const { ctx } = createGasHarness();
  const title = 'Studio Moodboard 🚀✨ Inspiration — ' + 'Design '.repeat(12);
  const shortName = ctx.buildAssetName_(title, '12345', 50);
  assert.ok(Array.from(shortName).length <= 50);
  // Ensure valid UTF-8 encoding with no lone surrogates
  assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(shortName));
});

console.log('\n=== Pinterest & Canva Integration Flow Tests ===');

test('Pinterest OAuth callback, boards/pins pagination, and best image variant selection', () => {
  const { ctx, store } = createGasHarness((url, params) => {
    if (url === 'https://api.pinterest.com/v5/oauth/token') {
      assert.ok(params.headers.Authorization.startsWith('Basic '));
      return {
        status: 200,
        body: {
          access_token: 'pina_test_access',
          refresh_token: 'pinr_test_refresh',
          expires_in: 2592000,
          refresh_token_expires_in: 5184000,
          scope: 'boards:read pins:read'
        }
      };
    }
    if (url.startsWith('https://api.pinterest.com/v5/boards?page_size=1')) {
      return { status: 200, body: { items: [{ id: '111', name: 'Inspo', owner: { username: 'creator' } }] } };
    }
    if (url.startsWith('https://api.pinterest.com/v5/boards/111/pins')) {
      return {
        status: 200,
        body: {
          bookmark: 'next_page_cursor',
          items: [
            {
              id: '9001',
              title: 'Minimal Chair',
              board_id: '111',
              media: {
                media_type: 'image',
                images: {
                  '150x150': { width: 150, height: 150, url: 'https://i.pinimg.com/150x150/a.jpg' },
                  '600x': { width: 600, height: 900, url: 'https://i.pinimg.com/600x/a.jpg' },
                  '1200x': { width: 1200, height: 1800, url: 'https://i.pinimg.com/1200x/a.jpg' }
                }
              }
            },
            {
              id: '9002',
              title: 'Reel Video',
              board_id: '111',
              media: {
                media_type: 'video',
                images: { '600x': { width: 600, height: 900, url: 'https://i.pinimg.com/600x/v.jpg' } }
              }
            }
          ]
        }
      };
    }
    throw new Error('Unexpected URL: ' + url);
  });

  store.set('PINTEREST_CLIENT_ID', '12345');
  store.set('PINTEREST_CLIENT_SECRET', 'secret_xyz');

  const authRes = ctx.startOAuthFlow('pinterest');
  assert.strictEqual(authRes.ok, true);
  assert.ok(authRes.data.authUrl.includes('scope=boards%3Aread%2Cpins%3Aread'));
  const stMatch = authRes.data.authUrl.match(/state=([^&]+)/);
  const stateVal = decodeURIComponent(stMatch[1]);

  const cbFlash = ctx.processOAuthCallback_({ code: 'pin_code_1', state: stateVal });
  assert.strictEqual(cbFlash.type, 'success');

  const pinsRes = ctx.getBoardPins('111', null, 50);
  assert.strictEqual(pinsRes.ok, true);
  assert.strictEqual(pinsRes.data.hasMore, true);
  assert.strictEqual(pinsRes.data.pins[0].imageUrl, 'https://i.pinimg.com/1200x/a.jpg');
  assert.strictEqual(pinsRes.data.pins[0].previewUrl, 'https://i.pinimg.com/600x/a.jpg');
  assert.strictEqual(pinsRes.data.pins[0].isTransferable, true);
  assert.strictEqual(pinsRes.data.pins[1].isVideo, true);
  assert.strictEqual(pinsRes.data.pins[1].isTransferable, false);

  // Confirm bootstrap state never leaks tokens or secrets
  const boot = JSON.stringify(ctx.getBootstrapState());
  assert.ok(!boot.includes('pina_test_access'));
  assert.ok(!boot.includes('pinr_test_refresh'));
  assert.ok(!boot.includes('secret_xyz'));
});

test('Canva single-use refresh token rotation updates stored refresh token atomically', () => {
  let refreshCount = 0;
  const { ctx, store } = createGasHarness((url, params) => {
    if (url === 'https://api.canva.com/rest/v1/oauth/token') {
      refreshCount++;
      assert.ok(params.payload.includes('refresh_token=old_refresh_1'));
      return {
        status: 200,
        body: {
          access_token: 'new_access_2',
          refresh_token: 'new_refresh_2',
          expires_in: 14400,
          scope: 'asset:read asset:write'
        }
      };
    }
    throw new Error('Unexpected URL: ' + url);
  });

  store.set('CANVA_CLIENT_ID', 'OC-TEST');
  store.set('CANVA_CLIENT_SECRET', 'cnvca_secret');
  store.set('CANVA_TOKENS', JSON.stringify({
    accessToken: 'expired_access_1',
    refreshToken: 'old_refresh_1',
    expiresAt: Math.floor(Date.now() / 1000) - 10,
    scope: 'asset:read asset:write'
  }));

  const token = ctx.getValidCanvaAccessToken_();
  assert.strictEqual(token, 'new_access_2');
  assert.strictEqual(refreshCount, 1);

  const saved = JSON.parse(store.get('CANVA_TOKENS'));
  assert.strictEqual(saved.refreshToken, 'new_refresh_2');
});

test('Transfer Mode B: URL upload success, fetch_failed -> binary fallback, permanent error, duplicate skip', () => {
  let poll1Count = 0;
  let binaryUploaded = false;

  const { ctx, store } = createGasHarness((url, params) => {
    if (url === 'https://api.canva.com/rest/v1/url-asset-uploads') {
      const body = JSON.parse(params.payload);
      if (body.url.includes('pin1')) {
        return { status: 200, body: { job: { id: 'job_1', status: 'in_progress' } } };
      }
      if (body.url.includes('pin2')) {
        return { status: 200, body: { job: { id: 'job_2', status: 'failed', error: { code: 'fetch_failed', message: '403 from origin' } } } };
      }
      if (body.url.includes('pin3')) {
        return { status: 200, body: { job: { id: 'job_3', status: 'failed', error: { code: 'file_too_big', message: 'Too big' } } } };
      }
    }
    if (url === 'https://api.canva.com/rest/v1/url-asset-uploads/job_1') {
      poll1Count++;
      if (poll1Count === 1) return { status: 200, body: { job: { id: 'job_1', status: 'in_progress' } } };
      return { status: 200, body: { job: { id: 'job_1', status: 'success', asset: { id: 'ASSET_1', name: 'Pin One' } } } };
    }
    if (url === 'https://i.pinimg.com/1200x/pin2.jpg') {
      return { status: 200, headers: { 'Content-Type': 'image/jpeg' }, bytes: Buffer.from('jpegdata') };
    }
    if (url === 'https://api.canva.com/rest/v1/asset-uploads') {
      binaryUploaded = true;
      const meta = JSON.parse(params.headers['Asset-Upload-Metadata']);
      const decodedName = Buffer.from(meta.name_base64, 'base64').toString('utf8');
      assert.ok(decodedName.length >= 1 && Array.from(decodedName).length <= 50);
      return { status: 200, body: { job: { id: 'bjob_2', status: 'success', asset: { id: 'ASSET_2', name: decodedName } } } };
    }
    throw new Error('Unexpected URL: ' + url);
  });

  // Seed connected Pinterest + Canva state
  store.set('PINTEREST_CLIENT_ID', 'pid');
  store.set('PINTEREST_CLIENT_SECRET', 'psec');
  store.set('PINTEREST_TOKENS', JSON.stringify({ accessToken: 'p_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600 }));
  store.set('CANVA_CLIENT_ID', 'cid');
  store.set('CANVA_CLIENT_SECRET', 'csec');
  store.set('CANVA_TOKENS', JSON.stringify({ accessToken: 'c_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600, scope: 'asset:read asset:write' }));
  store.set('CANVA_META', JSON.stringify({ userId: 'u1', teamId: 't1', accountKey: 'u1:t1', scope: 'asset:read asset:write' }));

  const jobRes = ctx.createTransferJob({
    mode: 'selected_pins',
    boardId: '111',
    boardName: 'Test Board',
    skipDuplicates: true,
    allowBinaryFallback: true,
    pins: [
      { id: '1', title: 'Pin One', imageUrl: 'https://i.pinimg.com/1200x/pin1.jpg', mediaType: 'image' },
      { id: '2', title: 'Pin Two Long Fallback Title 🚀'.repeat(3), imageUrl: 'https://i.pinimg.com/1200x/pin2.jpg', mediaType: 'image' },
      { id: '3', title: 'Huge Pin', imageUrl: 'https://i.pinimg.com/1200x/pin3.jpg', mediaType: 'image' }
    ]
  });

  assert.strictEqual(jobRes.ok, true);
  let state = jobRes.data;
  for (let i = 0; i < 6 && (state.phase === 'transferring' || state.phase === 'collecting'); i++) {
    const step = ctx.stepTransferJob(state.jobId);
    assert.strictEqual(step.ok, true);
    state = step.data;
  }

  assert.strictEqual(state.phase, 'done');
  assert.strictEqual(binaryUploaded, true, 'Expected binary fallback to run on fetch_failed');
  assert.strictEqual(state.summary.completed, 2);
  assert.strictEqual(state.summary.failed, 1);
  assert.strictEqual(state.items.find((x) => x.id === '1').assetId, 'ASSET_1');
  assert.strictEqual(state.items.find((x) => x.id === '2').assetId, 'ASSET_2');
  assert.strictEqual(state.items.find((x) => x.id === '3').errorCode, 'file_too_big');

  // Re-submitting same pins with skipDuplicates: true must skip 1 & 2, NOT 3 (failed)!
  const dupRes = ctx.createTransferJob({
    mode: 'selected_pins',
    boardId: '111',
    boardName: 'Test Board',
    skipDuplicates: true,
    pins: [
      { id: '1', title: 'Pin One', imageUrl: 'https://i.pinimg.com/1200x/pin1.jpg', mediaType: 'image' },
      { id: '2', title: 'Pin Two', imageUrl: 'https://i.pinimg.com/1200x/pin2.jpg', mediaType: 'image' },
      { id: '3', title: 'Huge Pin', imageUrl: 'https://i.pinimg.com/1200x/pin3.jpg', mediaType: 'image' }
    ]
  });
  assert.strictEqual(dupRes.data.summary.skipped, 2);
  assert.strictEqual(dupRes.data.summary.waiting, 1, 'Failed pin must NOT be marked as completed duplicate');
});

test('Transfer Mode A: entire_board paginates across pages and supports cancel', () => {
  let pageCalls = 0;
  const { ctx, store } = createGasHarness((url) => {
    if (url.includes('/boards/222/pins')) {
      pageCalls++;
      if (pageCalls === 1) {
        return {
          status: 200,
          body: {
            bookmark: 'cursor_2',
            items: [{ id: '501', title: 'A', media: { media_type: 'image', images: { '600x': { width: 600, height: 600, url: 'https://i.pinimg.com/600x/501.jpg' } } } }]
          }
        };
      }
      return {
        status: 200,
        body: {
          bookmark: null,
          items: [{ id: '502', title: 'B', media: { media_type: 'image', images: { '600x': { width: 600, height: 600, url: 'https://i.pinimg.com/600x/502.jpg' } } } }]
        }
      };
    }
    throw new Error('Unexpected URL: ' + url);
  });

  store.set('PINTEREST_CLIENT_ID', 'pid');
  store.set('PINTEREST_CLIENT_SECRET', 'psec');
  store.set('PINTEREST_TOKENS', JSON.stringify({ accessToken: 'p_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600 }));
  store.set('CANVA_CLIENT_ID', 'cid');
  store.set('CANVA_CLIENT_SECRET', 'csec');
  store.set('CANVA_TOKENS', JSON.stringify({ accessToken: 'c_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600, scope: 'asset:read asset:write' }));
  store.set('CANVA_META', JSON.stringify({ userId: 'u1', teamId: 't1', accountKey: 'u1:t1', scope: 'asset:read asset:write' }));

  const created = ctx.createTransferJob({ mode: 'entire_board', boardId: '222', boardName: 'Moods', skipDuplicates: true });
  assert.strictEqual(created.data.phase, 'collecting');

  const cancelled = ctx.cancelTransferJob(created.data.jobId);
  assert.strictEqual(cancelled.ok, true);
  assert.strictEqual(cancelled.data.phase, 'cancelled');
  assert.strictEqual(pageCalls, 0);
});

test('Transfer Mode A: collects across 2 paginated pages and completes both Canva uploads', () => {
  let pageCalls = 0;
  const { ctx, store } = createGasHarness((url, params) => {
    if (url.includes('/boards/333/pins')) {
      pageCalls++;
      if (pageCalls === 1) {
        return {
          status: 200,
          body: {
            bookmark: 'cursor_p2',
            items: [{ id: '601', title: 'Page 1 Pin', media: { media_type: 'image', images: { '1200x': { width: 1200, height: 1500, url: 'https://i.pinimg.com/1200x/601.jpg' } } } }]
          }
        };
      }
      return {
        status: 200,
        body: {
          bookmark: null,
          items: [{ id: '602', title: 'Page 2 Pin', media: { media_type: 'image', images: { '1200x': { width: 1200, height: 1500, url: 'https://i.pinimg.com/1200x/602.jpg' } } } }]
        }
      };
    }
    if (url === 'https://api.canva.com/rest/v1/url-asset-uploads') {
      const body = JSON.parse(params.payload);
      const id = body.url.includes('601') ? '601' : '602';
      return { status: 200, body: { job: { id: 'j_' + id, status: 'success', asset: { id: 'CANVA_' + id, name: body.name } } } };
    }
    throw new Error('Unexpected URL: ' + url);
  });

  store.set('PINTEREST_CLIENT_ID', 'pid');
  store.set('PINTEREST_CLIENT_SECRET', 'psec');
  store.set('PINTEREST_TOKENS', JSON.stringify({ accessToken: 'p_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600 }));
  store.set('CANVA_CLIENT_ID', 'cid');
  store.set('CANVA_CLIENT_SECRET', 'csec');
  store.set('CANVA_TOKENS', JSON.stringify({ accessToken: 'c_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600, scope: 'asset:read asset:write' }));
  store.set('CANVA_META', JSON.stringify({ userId: 'u1', teamId: 't1', accountKey: 'u1:t1', scope: 'asset:read asset:write' }));

  let state = ctx.createTransferJob({ mode: 'entire_board', boardId: '333', boardName: 'Full Board', skipDuplicates: true }).data;
  for (let i = 0; i < 6 && (state.phase === 'collecting' || state.phase === 'transferring'); i++) {
    const step = ctx.stepTransferJob(state.jobId);
    assert.strictEqual(step.ok, true);
    state = step.data;
  }

  assert.strictEqual(pageCalls, 2);
  assert.strictEqual(state.phase, 'done');
  assert.strictEqual(state.summary.total, 2);
  assert.strictEqual(state.summary.completed, 2);
  assert.strictEqual(state.summary.failed, 0);
});

test('All-duplicate job completes immediately without nested lock error', () => {
  const { ctx, store } = createGasHarness();
  store.set('PINTEREST_CLIENT_ID', 'pid');
  store.set('PINTEREST_CLIENT_SECRET', 'psec');
  store.set('PINTEREST_TOKENS', JSON.stringify({ accessToken: 'p_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600 }));
  store.set('CANVA_CLIENT_ID', 'cid');
  store.set('CANVA_CLIENT_SECRET', 'csec');
  store.set('CANVA_TOKENS', JSON.stringify({ accessToken: 'c_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600, scope: 'asset:read asset:write' }));
  store.set('CANVA_META', JSON.stringify({ userId: 'u1', teamId: 't1', accountKey: 'u1:t1', scope: 'asset:read asset:write' }));
  ctx.recordCompletedTransfer_('u1:t1', '777', { assetId: 'EXISTING_777', boardId: '111' });

  const res = ctx.createTransferJob({
    mode: 'selected_pins',
    boardId: '111',
    boardName: 'Dups',
    skipDuplicates: true,
    pins: [{ id: '777', title: 'Already Sent', imageUrl: 'https://i.pinimg.com/1200x/777.jpg', mediaType: 'image' }]
  });
  assert.strictEqual(res.ok, true);
  assert.strictEqual(res.data.phase, 'done');
  assert.strictEqual(res.data.summary.skipped, 1);
  assert.strictEqual(res.data.summary.completed, 0);

  // Explicit override (skipDuplicates: false) must queue the duplicate for re-upload
  const overrideRes = ctx.createTransferJob({
    mode: 'selected_pins',
    boardId: '111',
    boardName: 'Dups Override',
    skipDuplicates: false,
    pins: [{ id: '777', title: 'Re-send', imageUrl: 'https://i.pinimg.com/1200x/777.jpg', mediaType: 'image' }]
  });
  assert.strictEqual(overrideRes.ok, true);
  assert.strictEqual(overrideRes.data.phase, 'transferring');
  assert.strictEqual(overrideRes.data.summary.waiting, 1);
  assert.strictEqual(overrideRes.data.items[0].isDuplicate, true);
});

test('HTTP 429 rate limit sets bounded retry backoff and retryFailed skips permanent errors', () => {
  let attempt = 0;
  const { ctx, store } = createGasHarness((url) => {
    if (url === 'https://api.canva.com/rest/v1/url-asset-uploads') {
      attempt++;
      if (attempt === 1) {
        return { status: 429, headers: { 'Retry-After': '30' }, body: { code: 'too_many_requests', message: 'Slow down' } };
      }
      return { status: 200, body: { job: { id: 'j_429', status: 'failed', error: { code: 'import_failed', message: 'Temporary glitch' } } } };
    }
    throw new Error('Unexpected URL: ' + url);
  });

  store.set('PINTEREST_CLIENT_ID', 'pid');
  store.set('PINTEREST_CLIENT_SECRET', 'psec');
  store.set('PINTEREST_TOKENS', JSON.stringify({ accessToken: 'p_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600 }));
  store.set('CANVA_CLIENT_ID', 'cid');
  store.set('CANVA_CLIENT_SECRET', 'csec');
  store.set('CANVA_TOKENS', JSON.stringify({ accessToken: 'c_ok', expiresAt: Math.floor(Date.now() / 1000) + 3600, scope: 'asset:read asset:write' }));
  store.set('CANVA_META', JSON.stringify({ userId: 'u1', teamId: 't1', accountKey: 'u1:t1', scope: 'asset:read asset:write' }));

  const created = ctx.createTransferJob({
    mode: 'selected_pins',
    boardId: '111',
    boardName: 'Retry Test',
    skipDuplicates: true,
    pins: [
      { id: '801', title: 'Retryable Pin', imageUrl: 'https://i.pinimg.com/1200x/801.jpg', mediaType: 'image' },
      { id: '802', title: 'Video Pin', imageUrl: 'https://i.pinimg.com/1200x/802.jpg', mediaType: 'video', isVideo: true }
    ]
  });
  assert.strictEqual(created.ok, true);

  // First step hits 429 and schedules retry instead of failing permanently
  const step1 = ctx.stepTransferJob(created.data.jobId);
  assert.strictEqual(step1.ok, true);
  const item801 = step1.data.items.find((x) => x.id === '801');
  assert.strictEqual(item801.status, 'waiting');
  assert.strictEqual(item801.errorCode, 'rate_limited');

  // Force cooldown expiry and step again -> fails with import_failed
  const jobObj = ctx.loadTransferJob_();
  jobObj.items[0].nr = 0;
  ctx.saveTransferJob_(jobObj);
  const step2 = ctx.stepTransferJob(created.data.jobId);
  assert.strictEqual(step2.data.phase, 'done');
  assert.strictEqual(step2.data.summary.failed, 2);
  assert.strictEqual(step2.data.summary.retryableFailed, 1);

  // retryFailedTransferItems re-queues 801 (import_failed) but NOT 802 (video_pin_unsupported)
  const requeued = ctx.retryFailedTransferItems(created.data.jobId);
  assert.strictEqual(requeued.ok, true);
  assert.strictEqual(requeued.data.items.find((x) => x.id === '801').status, 'waiting');
  assert.strictEqual(requeued.data.items.find((x) => x.id === '802').status, 'failed');
});

console.log(`\nDone: ${passed} passed.\n`);

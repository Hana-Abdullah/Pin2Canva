/**
 * Pin2Canva — Storage.gs
 * Secure Script Properties storage, LockService helpers, chunked JSON persistence,
 * OAuth state/PKCE management, duplicate-transfer registry, and safe server logging.
 *
 * Security notes:
 * - All API credentials and OAuth tokens live exclusively in PropertiesService.getScriptProperties().
 * - Tokens, client secrets, and authorization codes are NEVER logged or returned to the client.
 * - Chunked storage keeps every property value safely under Apps Script's 9 KB per-value limit.
 */

var STORAGE_KEYS = Object.freeze({
  // Required user-supplied credentials (entered in Apps Script > Project Settings > Script Properties)
  PINTEREST_CLIENT_ID: 'PINTEREST_CLIENT_ID',
  PINTEREST_CLIENT_SECRET: 'PINTEREST_CLIENT_SECRET',
  PINTEREST_ENV: 'PINTEREST_ENV', // Optional: 'production' (default) or 'sandbox'

  CANVA_CLIENT_ID: 'CANVA_CLIENT_ID',
  CANVA_CLIENT_SECRET: 'CANVA_CLIENT_SECRET',
  CANVA_INCLUDE_PROFILE: 'CANVA_INCLUDE_PROFILE', // Optional: 'true' to also request profile:read

  WEB_APP_URL: 'WEB_APP_URL', // Optional explicit override for deployed /exec URL
  OWNER_EMAIL: 'OWNER_EMAIL', // Optional explicit Google account email allowlist

  // Managed OAuth tokens (JSON objects stored server-side only)
  PINTEREST_TOKENS: 'PINTEREST_TOKENS',
  PINTEREST_META: 'PINTEREST_META',

  CANVA_TOKENS: 'CANVA_TOKENS',
  CANVA_META: 'CANVA_META',

  // Single-use OAuth CSRF states (JSON map keyed by state token; 15-min TTL)
  OAUTH_STATES_PREFIX: 'OAUTH_STATE_',

  // Rate-limit coordination timestamps
  RATE_LIMIT_PREFIX: 'RATELIMIT_',

  // Duplicate prevention registry (chunked JSON shards)
  DUP_META: 'DUP_META',
  DUP_CHUNK_PREFIX: 'DUP_CHUNK_',

  // Active resumable transfer job (meta + chunked item shards)
  TX_META: 'TX_META',
  TX_CHUNK_PREFIX: 'TX_CHUNK_',

  // Recent transfer summaries (capped compact list)
  TX_HISTORY: 'TX_HISTORY'
});

var STORAGE_LIMITS = Object.freeze({
  MAX_CHUNK_BYTES: 7200, // Safely below Google Apps Script 9 KB (9,216 B) property value limit
  OAUTH_STATE_TTL_MS: 15 * 60 * 1000, // 15 minutes
  MAX_OAUTH_STATES: 10,
  MAX_HISTORY_ITEMS: 25,
  LOCK_TIMEOUT_MS: 15000
});

/**
 * Returns the ScriptProperties store.
 */
function getScriptProps_() {
  return PropertiesService.getScriptProperties();
}

/**
 * Reads a trimmed string Script Property or empty string.
 */
function getConfigProperty_(key) {
  var val = getScriptProps_().getProperty(key);
  return val ? String(val).trim() : '';
}

/**
 * Parses a JSON Script Property safely, returning fallback if missing/corrupt.
 */
function getJsonProperty_(key, fallback) {
  var raw = getScriptProps_().getProperty(key);
  if (!raw) {
    return fallback;
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    logSafe_('WARN', 'Storage', 'Failed to parse JSON property: ' + key, { reason: err.message });
    return fallback;
  }
}

/**
 * Writes a JSON value to a Script Property after validating byte size.
 */
function setJsonProperty_(key, value) {
  var serialized = JSON.stringify(value);
  var byteLen = getUtf8ByteLength_(serialized);
  if (byteLen > 8900) {
    throw new Error('Property "' + key + '" exceeds safe Script Properties size limit (' + byteLen + ' bytes).');
  }
  getScriptProps_().setProperty(key, serialized);
}

/**
 * Deletes a Script Property safely.
 */
function deletePropertySafe_(key) {
  getScriptProps_().deleteProperty(key);
}

/**
 * Executes fn while holding the script-wide lock to prevent concurrent token refreshes
 * (critical for Canva single-use refresh tokens) or duplicate batch writes.
 */
function withScriptLock_(fn, timeoutMs) {
  var lock = LockService.getScriptLock();
  var waitMs = typeof timeoutMs === 'number' ? timeoutMs : STORAGE_LIMITS.LOCK_TIMEOUT_MS;
  var acquired = lock.tryLock(waitMs);
  if (!acquired) {
    throw new Error('Another Pin2Canva operation is currently in progress. Please try again in a few seconds.');
  }
  try {
    return fn();
  } finally {
    try {
      lock.releaseLock();
    } catch (ignore) {
      // Lock may already be released
    }
  }
}

/**
 * Computes UTF-8 byte length accurately in both GAS and Node.
 */
function getUtf8ByteLength_(str) {
  var s = String(str || '');
  if (typeof Utilities !== 'undefined' && Utilities.newBlob) {
    return Utilities.newBlob(s, 'text/plain; charset=utf-8').getBytes().length;
  }
  var bytes = 0;
  for (var i = 0; i < s.length; i++) {
    var code = s.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xD800 && code <= 0xDBFF) {
      bytes += 4;
      i++;
    } else bytes += 3;
  }
  return bytes;
}

/**
 * Safe structured server logger that strips potential secrets/tokens/codes.
 */
function logSafe_(level, moduleName, message, meta) {
  var safeMeta = meta ? redactSensitiveFields_(meta) : undefined;
  var entry = '[' + new Date().toISOString() + '] [' + level + '] [' + moduleName + '] ' + message;
  if (safeMeta !== undefined) {
    try {
      entry += ' ' + JSON.stringify(safeMeta);
    } catch (ignore) {
      // Keep base message
    }
  }
  if (typeof Logger !== 'undefined' && Logger.log) {
    Logger.log(entry);
  }
}

/**
 * Recursively redacts keys that could contain secrets or tokens before logging.
 */
function redactSensitiveFields_(value) {
  if (value === null || value === undefined) return value;
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map(redactSensitiveFields_);
  }
  var blockedPattern = /(token|secret|password|authorization|code_verifier|codeverifier|authcode|^code$|cookie|credential|basic)/i;
  var out = {};
  var keys = Object.keys(value);
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    if (blockedPattern.test(k)) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactSensitiveFields_(value[k]);
    }
  }
  return out;
}

/* ============================================================================
 * OAuth Cryptographic Helpers (State + PKCE)
 * ============================================================================ */

/**
 * Base64url encoding without padding per RFC 7636 / RFC 4648.
 */
function toBase64Url_(bytes) {
  var b64 = Utilities.base64EncodeWebSafe(bytes);
  return b64.replace(/=+$/g, '');
}

/**
 * Generates a high-entropy random URL-safe string (>= 43 chars).
 */
function generateRandomUrlSafeToken_(chunks) {
  var count = chunks || 2;
  var combined = [];
  for (var i = 0; i < count; i++) {
    var entropy = [
      Utilities.getUuid(),
      Utilities.getUuid(),
      String(Date.now()),
      String(Math.random()),
      String(i)
    ].join(':');
    var digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, entropy, Utilities.Charset.UTF_8);
    combined = combined.concat(digest);
  }
  return toBase64Url_(combined);
}

/**
 * Generates a PKCE verifier and S256 code challenge per RFC 7636.
 * Verifier length is 86 chars (within allowed 43–128 chars, [A-Za-z0-9-_]).
 */
function generatePkcePair_() {
  var codeVerifier = generateRandomUrlSafeToken_(2);
  var challengeBytes = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    codeVerifier,
    Utilities.Charset.ASCII
  );
  var codeChallenge = toBase64Url_(challengeBytes);
  return {
    codeVerifier: codeVerifier,
    codeChallenge: codeChallenge,
    codeChallengeMethod: 'S256'
  };
}

/**
 * Stores a single-use OAuth CSRF state mapped to provider and optional PKCE verifier.
 * Cleans up expired states automatically.
 */
function storeOAuthState_(provider, data) {
  return withScriptLock_(function () {
    var props = getScriptProps_();
    var all = props.getProperties();
    var now = Date.now();
    var activeStates = [];

    Object.keys(all).forEach(function (k) {
      if (k.indexOf(STORAGE_KEYS.OAUTH_STATES_PREFIX) === 0) {
        try {
          var parsed = JSON.parse(all[k]);
          if (!parsed || !parsed.expiresAt || parsed.expiresAt < now) {
            props.deleteProperty(k);
          } else {
            activeStates.push({ key: k, createdAt: parsed.createdAt || 0 });
          }
        } catch (err) {
          props.deleteProperty(k);
        }
      }
    });

    // Cap stored OAuth states to avoid Script Properties bloat
    if (activeStates.length >= STORAGE_LIMITS.MAX_OAUTH_STATES) {
      activeStates.sort(function (a, b) { return a.createdAt - b.createdAt; });
      var toRemove = activeStates.length - STORAGE_LIMITS.MAX_OAUTH_STATES + 1;
      for (var i = 0; i < toRemove; i++) {
        props.deleteProperty(activeStates[i].key);
      }
    }

    var state = generateRandomUrlSafeToken_(1);
    var record = {
      provider: provider,
      createdAt: now,
      expiresAt: now + STORAGE_LIMITS.OAUTH_STATE_TTL_MS,
      redirectUri: data && data.redirectUri ? data.redirectUri : '',
      codeVerifier: data && data.codeVerifier ? data.codeVerifier : '',
      ownerEmail: data && data.ownerEmail ? data.ownerEmail : ''
    };
    props.setProperty(STORAGE_KEYS.OAUTH_STATES_PREFIX + state, JSON.stringify(record));
    return state;
  });
}

/**
 * Atomically validates and consumes (deletes) a single-use OAuth CSRF state.
 * Returns the stored state record, or null if invalid/expired/replayed.
 */
function consumeOAuthState_(state) {
  if (!state || typeof state !== 'string' || state.length < 16 || state.length > 256) {
    return null;
  }
  return withScriptLock_(function () {
    var props = getScriptProps_();
    var key = STORAGE_KEYS.OAUTH_STATES_PREFIX + state;
    var raw = props.getProperty(key);
    if (!raw) {
      return null;
    }
    // Single-use: delete immediately before any further checks
    props.deleteProperty(key);
    try {
      var record = JSON.parse(raw);
      if (!record || !record.provider || !record.expiresAt || record.expiresAt < Date.now()) {
        return null;
      }
      return record;
    } catch (err) {
      return null;
    }
  });
}

/**
 * Constant-time string comparison for sensitive token/state comparisons.
 */
function safeStringEquals_(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  var mismatch = 0;
  for (var i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

/* ============================================================================
 * Token & Metadata Storage
 * ============================================================================ */

function getStoredTokens_(provider) {
  var key = provider === 'pinterest' ? STORAGE_KEYS.PINTEREST_TOKENS : STORAGE_KEYS.CANVA_TOKENS;
  return getJsonProperty_(key, null);
}

function saveStoredTokens_(provider, tokens) {
  var key = provider === 'pinterest' ? STORAGE_KEYS.PINTEREST_TOKENS : STORAGE_KEYS.CANVA_TOKENS;
  setJsonProperty_(key, tokens);
}

function clearStoredTokens_(provider) {
  var tokenKey = provider === 'pinterest' ? STORAGE_KEYS.PINTEREST_TOKENS : STORAGE_KEYS.CANVA_TOKENS;
  var metaKey = provider === 'pinterest' ? STORAGE_KEYS.PINTEREST_META : STORAGE_KEYS.CANVA_META;
  deletePropertySafe_(tokenKey);
  deletePropertySafe_(metaKey);
}

function getProviderMeta_(provider) {
  var key = provider === 'pinterest' ? STORAGE_KEYS.PINTEREST_META : STORAGE_KEYS.CANVA_META;
  return getJsonProperty_(key, null);
}

function saveProviderMeta_(provider, meta) {
  var key = provider === 'pinterest' ? STORAGE_KEYS.PINTEREST_META : STORAGE_KEYS.CANVA_META;
  setJsonProperty_(key, meta);
}

/* ============================================================================
 * Rate-Limit Timestamp Helpers
 * ============================================================================ */

function getLastApiCallAt_(bucket) {
  var raw = getScriptProps_().getProperty(STORAGE_KEYS.RATE_LIMIT_PREFIX + bucket);
  return raw ? Number(raw) || 0 : 0;
}

function setLastApiCallAt_(bucket, timestampMs) {
  getScriptProps_().setProperty(STORAGE_KEYS.RATE_LIMIT_PREFIX + bucket, String(timestampMs));
}

/* ============================================================================
 * Duplicate-Transfer Registry (pinId + canvaAccountKey) — Sharded Storage
 * ============================================================================ */

/**
 * Builds the composite key combining Pinterest pin ID and Canva account identity.
 */
function buildDuplicateKey_(canvaAccountKey, pinId) {
  return String(canvaAccountKey || 'unknown') + '::' + String(pinId);
}

/**
 * Loads the entire duplicate registry map from sharded Script Properties.
 */
function loadDuplicateRegistry_() {
  var props = getScriptProps_();
  var metaRaw = props.getProperty(STORAGE_KEYS.DUP_META);
  if (!metaRaw) {
    return {};
  }
  var meta;
  try {
    meta = JSON.parse(metaRaw);
  } catch (err) {
    logSafe_('WARN', 'Storage', 'Corrupt DUP_META; returning empty registry');
    return {};
  }
  var count = Number(meta.shardCount) || 0;
  var merged = {};
  for (var i = 0; i < count; i++) {
    var chunkRaw = props.getProperty(STORAGE_KEYS.DUP_CHUNK_PREFIX + i);
    if (!chunkRaw) continue;
    try {
      var chunk = JSON.parse(chunkRaw);
      var keys = Object.keys(chunk);
      for (var j = 0; j < keys.length; j++) {
        merged[keys[j]] = chunk[keys[j]];
      }
    } catch (err) {
      logSafe_('WARN', 'Storage', 'Corrupt duplicate shard ' + i);
    }
  }
  return merged;
}

/**
 * Saves the duplicate registry map across safely sized (< 7.2 KB) shards.
 */
function saveDuplicateRegistry_(registry) {
  var props = getScriptProps_();
  var prevMetaRaw = props.getProperty(STORAGE_KEYS.DUP_META);
  var prevCount = 0;
  if (prevMetaRaw) {
    try {
      prevCount = Number(JSON.parse(prevMetaRaw).shardCount) || 0;
    } catch (ignore) {
      prevCount = 0;
    }
  }

  var keys = Object.keys(registry);
  var shards = [];
  var current = {};
  var currentLen = 2; // "{}"

  for (var i = 0; i < keys.length; i++) {
    var k = keys[i];
    var entryJson = JSON.stringify(k) + ':' + JSON.stringify(registry[k]);
    var addedLen = getUtf8ByteLength_(entryJson) + 1;
    if (Object.keys(current).length > 0 && currentLen + addedLen > STORAGE_LIMITS.MAX_CHUNK_BYTES) {
      shards.push(current);
      current = {};
      currentLen = 2;
    }
    current[k] = registry[k];
    currentLen += addedLen;
  }
  if (Object.keys(current).length > 0) {
    shards.push(current);
  }

  var updates = {};
  for (var s = 0; s < shards.length; s++) {
    updates[STORAGE_KEYS.DUP_CHUNK_PREFIX + s] = JSON.stringify(shards[s]);
  }
  updates[STORAGE_KEYS.DUP_META] = JSON.stringify({
    shardCount: shards.length,
    totalEntries: keys.length,
    updatedAt: Date.now()
  });

  props.setProperties(updates, false);

  // Remove orphaned trailing shards if registry shrank
  for (var oldIdx = shards.length; oldIdx < prevCount; oldIdx++) {
    props.deleteProperty(STORAGE_KEYS.DUP_CHUNK_PREFIX + oldIdx);
  }
}

/**
 * Records a confirmed successful transfer for duplicate prevention.
 * Must ONLY be called after Canva confirms job.status === 'success' with an asset ID.
 */
function recordCompletedTransfer_(canvaAccountKey, pinId, record) {
  if (!canvaAccountKey || !pinId || !record || !record.assetId) {
    return;
  }
  withScriptLock_(function () {
    var reg = loadDuplicateRegistry_();
    var composite = buildDuplicateKey_(canvaAccountKey, pinId);
    reg[composite] = {
      a: String(record.assetId), // Canva asset ID
      t: Math.floor(Date.now() / 1000), // Unix seconds
      b: String(record.boardId || '') // Pinterest board ID
    };
    saveDuplicateRegistry_(reg);
  });
}

/**
 * Looks up duplicate status for a list of pin IDs under the given Canva account identity.
 */
function getDuplicateMapForPins_(canvaAccountKey, pinIds) {
  if (!canvaAccountKey || !pinIds || !pinIds.length) {
    return {};
  }
  var reg = loadDuplicateRegistry_();
  var result = {};
  for (var i = 0; i < pinIds.length; i++) {
    var pinId = String(pinIds[i]);
    var entry = reg[buildDuplicateKey_(canvaAccountKey, pinId)];
    if (entry) {
      result[pinId] = {
        assetId: entry.a,
        transferredAt: entry.t ? entry.t * 1000 : null,
        boardId: entry.b || ''
      };
    }
  }
  return result;
}

/**
 * Returns total count of recorded successful transfers in the duplicate registry.
 */
function getDuplicateRegistryStats_() {
  var meta = getJsonProperty_(STORAGE_KEYS.DUP_META, null);
  return {
    totalEntries: meta ? Number(meta.totalEntries) || 0 : 0,
    updatedAt: meta ? meta.updatedAt || null : null
  };
}

/**
 * Clears the duplicate registry explicitly when requested by the user.
 */
function clearDuplicateRegistry_() {
  withScriptLock_(function () {
    var props = getScriptProps_();
    var metaRaw = props.getProperty(STORAGE_KEYS.DUP_META);
    var count = 0;
    if (metaRaw) {
      try {
        count = Number(JSON.parse(metaRaw).shardCount) || 0;
      } catch (ignore) {
        count = 0;
      }
    }
    for (var i = 0; i < count; i++) {
      props.deleteProperty(STORAGE_KEYS.DUP_CHUNK_PREFIX + i);
    }
    props.deleteProperty(STORAGE_KEYS.DUP_META);
  });
}

/* ============================================================================
 * Chunked Transfer Job Queue Storage
 * ============================================================================ */

function loadTransferJob_() {
  var meta = getJsonProperty_(STORAGE_KEYS.TX_META, null);
  if (!meta) return null;

  var props = getScriptProps_();
  var count = Number(meta.itemShardCount) || 0;
  var items = [];
  for (var i = 0; i < count; i++) {
    var raw = props.getProperty(STORAGE_KEYS.TX_CHUNK_PREFIX + i);
    if (!raw) continue;
    try {
      var arr = JSON.parse(raw);
      if (Array.isArray(arr)) {
        for (var j = 0; j < arr.length; j++) {
          items.push(arr[j]);
        }
      }
    } catch (err) {
      logSafe_('WARN', 'Storage', 'Failed parsing transfer item shard ' + i);
    }
  }
  meta.items = items;
  return meta;
}

function saveTransferJob_(job) {
  var props = getScriptProps_();
  var prevMeta = getJsonProperty_(STORAGE_KEYS.TX_META, null);
  var prevCount = prevMeta ? Number(prevMeta.itemShardCount) || 0 : 0;

  var items = Array.isArray(job.items) ? job.items : [];
  var shards = [];
  var current = [];
  var currentLen = 2;

  for (var i = 0; i < items.length; i++) {
    var encoded = JSON.stringify(items[i]);
    var addedLen = getUtf8ByteLength_(encoded) + 1;
    if (current.length > 0 && currentLen + addedLen > STORAGE_LIMITS.MAX_CHUNK_BYTES) {
      shards.push(current);
      current = [];
      currentLen = 2;
    }
    current.push(items[i]);
    currentLen += addedLen;
  }
  if (current.length > 0) {
    shards.push(current);
  }

  var metaCopy = {};
  Object.keys(job).forEach(function (k) {
    if (k !== 'items') metaCopy[k] = job[k];
  });
  metaCopy.itemShardCount = shards.length;
  metaCopy.itemCount = items.length;
  metaCopy.updatedAt = Date.now();

  var updates = {};
  for (var s = 0; s < shards.length; s++) {
    updates[STORAGE_KEYS.TX_CHUNK_PREFIX + s] = JSON.stringify(shards[s]);
  }
  updates[STORAGE_KEYS.TX_META] = JSON.stringify(metaCopy);

  props.setProperties(updates, false);

  for (var oldIdx = shards.length; oldIdx < prevCount; oldIdx++) {
    props.deleteProperty(STORAGE_KEYS.TX_CHUNK_PREFIX + oldIdx);
  }
}

function deleteTransferJob_() {
  var props = getScriptProps_();
  var meta = getJsonProperty_(STORAGE_KEYS.TX_META, null);
  var count = meta ? Number(meta.itemShardCount) || 0 : 0;
  for (var i = 0; i < count; i++) {
    props.deleteProperty(STORAGE_KEYS.TX_CHUNK_PREFIX + i);
  }
  props.deleteProperty(STORAGE_KEYS.TX_META);
}

function appendTransferHistoryLocked_(summary) {
  var list = getJsonProperty_(STORAGE_KEYS.TX_HISTORY, []);
  if (!Array.isArray(list)) list = [];
  // Replace existing entry with same jobId if updating
  list = list.filter(function (entry) { return entry.jobId !== summary.jobId; });
  list.unshift(summary);
  while (list.length > STORAGE_LIMITS.MAX_HISTORY_ITEMS) {
    list.pop();
  }
  setJsonProperty_(STORAGE_KEYS.TX_HISTORY, list);
}

function appendTransferHistory_(summary) {
  withScriptLock_(function () {
    appendTransferHistoryLocked_(summary);
  });
}

function getTransferHistoryList_() {
  var list = getJsonProperty_(STORAGE_KEYS.TX_HISTORY, []);
  return Array.isArray(list) ? list : [];
}

/**
 * Computes a clean URL-safe asset name constrained to maxLen characters (counting Unicode chars).
 * Canva /asset-uploads requires unencoded name <= 50 chars; /url-asset-uploads allows <= 255 chars.
 */
function buildAssetName_(rawTitle, pinId, maxLen) {
  var limit = maxLen || 50;
  var fallback = 'Pinterest Pin ' + String(pinId || '').trim();
  var cleaned = String(rawTitle || '').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();
  var base = cleaned || fallback;

  // Slice by Unicode code points so surrogate pairs (emoji) are never split mid-character
  var codePoints = Array.from ? Array.from(base) : base.split('');
  if (codePoints.length > limit) {
    base = codePoints.slice(0, limit).join('').trim();
  }
  return base || fallback.slice(0, limit);
}

/**
 * Parses Retry-After header (seconds or HTTP date) into milliseconds, clamped reasonably.
 */
function parseRetryAfterMs_(headers) {
  if (!headers) return 0;
  var val = headers['Retry-After'] || headers['retry-after'] || '';
  if (!val) return 0;
  var asNum = Number(val);
  if (!isNaN(asNum) && asNum >= 0) {
    return Math.min(Math.max(Math.round(asNum * 1000), 1000), 60000);
  }
  var parsedDate = Date.parse(String(val));
  if (!isNaN(parsedDate)) {
    return Math.min(Math.max(parsedDate - Date.now(), 1000), 60000);
  }
  return 0;
}

/**
 * Validates that a URL is an absolute HTTPS (or HTTP) URL within length bounds.
 */
function isValidHttpUrl_(url, maxLen) {
  if (typeof url !== 'string') return false;
  var trimmed = url.trim();
  var limit = maxLen || 2048;
  if (trimmed.length < 8 || trimmed.length > limit) return false;
  return /^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(trimmed);
}

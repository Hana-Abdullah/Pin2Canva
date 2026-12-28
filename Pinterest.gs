/**
 * Pin2Canva — Pinterest.gs
 * Pinterest API v5 OAuth 2.0 authentication, token refresh, board listing,
 * board pin retrieval, pagination, and best-image-variant extraction.
 *
 * Verified against official Pinterest API v5 docs:
 * - Auth URL:   https://www.pinterest.com/oauth/
 * - Token URL:  https://api.pinterest.com/v5/oauth/token (sandbox: api-sandbox.pinterest.com)
 * - Revoke URL: https://api.pinterest.com/v5/oauth/token/revoke
 * - Boards:     GET /v5/boards
 * - Board Pins: GET /v5/boards/{board_id}/pins
 * - Minimal scopes requested: boards:read, pins:read
 */

var PINTEREST_CONFIG = Object.freeze({
  AUTH_URL: 'https://www.pinterest.com/oauth/',
  PROD_API_BASE: 'https://api.pinterest.com/v5',
  SANDBOX_API_BASE: 'https://api-sandbox.pinterest.com/v5',
  SCOPES: 'boards:read,pins:read',
  TOKEN_REFRESH_BUFFER_SEC: 300, // Refresh 5 minutes before expiry
  DEFAULT_BOARD_PAGE_SIZE: 25,
  DEFAULT_PIN_PAGE_SIZE: 50,
  MAX_PAGE_SIZE: 100
});

/**
 * Returns Pinterest API base URL according to PINTEREST_ENV Script Property.
 */
function getPinterestApiBase_() {
  var env = getConfigProperty_(STORAGE_KEYS.PINTEREST_ENV).toLowerCase();
  return env === 'sandbox' ? PINTEREST_CONFIG.SANDBOX_API_BASE : PINTEREST_CONFIG.PROD_API_BASE;
}

/**
 * Returns Pinterest environment label ('production' or 'sandbox').
 */
function getPinterestEnv_() {
  return getConfigProperty_(STORAGE_KEYS.PINTEREST_ENV).toLowerCase() === 'sandbox' ? 'sandbox' : 'production';
}

/**
 * Checks whether Pinterest API client credentials are configured (without returning values).
 */
function isPinterestConfigured_() {
  return Boolean(
    getConfigProperty_(STORAGE_KEYS.PINTEREST_CLIENT_ID) &&
    getConfigProperty_(STORAGE_KEYS.PINTEREST_CLIENT_SECRET)
  );
}

/**
 * Returns the HTTP Basic Authorization header for Pinterest OAuth token endpoints.
 */
function getPinterestBasicAuthHeader_() {
  var clientId = getConfigProperty_(STORAGE_KEYS.PINTEREST_CLIENT_ID);
  var clientSecret = getConfigProperty_(STORAGE_KEYS.PINTEREST_CLIENT_SECRET);
  if (!clientId || !clientSecret) {
    throw createApiError_('pinterest_not_configured', 'Pinterest Client ID or Client Secret is not configured in Script Properties.', 0, false);
  }
  return 'Basic ' + Utilities.base64Encode(clientId + ':' + clientSecret, Utilities.Charset.UTF_8);
}

/**
 * Builds a Pinterest OAuth 2.0 authorization URL with a single-use CSRF state token.
 */
function buildPinterestAuthUrl_(redirectUri, ownerEmail) {
  var clientId = getConfigProperty_(STORAGE_KEYS.PINTEREST_CLIENT_ID);
  var clientSecret = getConfigProperty_(STORAGE_KEYS.PINTEREST_CLIENT_SECRET);
  if (!clientId || !clientSecret) {
    throw createApiError_(
      'pinterest_not_configured',
      'Pinterest credentials are missing. Add PINTEREST_CLIENT_ID and PINTEREST_CLIENT_SECRET in Apps Script Project Settings > Script Properties.',
      0,
      false
    );
  }
  if (!isValidHttpUrl_(redirectUri)) {
    throw createApiError_('invalid_redirect_uri', 'Web App URL is not available yet. Deploy the app as a Web App first (or set WEB_APP_URL in Script Properties).', 0, false);
  }

  var state = storeOAuthState_('pinterest', {
    redirectUri: redirectUri,
    ownerEmail: ownerEmail || ''
  });

  var params = [
    'client_id=' + encodeURIComponent(clientId),
    'redirect_uri=' + encodeURIComponent(redirectUri),
    'response_type=code',
    'scope=' + encodeURIComponent(PINTEREST_CONFIG.SCOPES),
    'state=' + encodeURIComponent(state)
  ];

  return PINTEREST_CONFIG.AUTH_URL + '?' + params.join('&');
}

/**
 * Exchanges an OAuth authorization code for Pinterest access & continuous refresh tokens.
 */
function handlePinterestOAuthCallback_(code, stateRecord) {
  if (!code) {
    throw createApiError_('pinterest_auth_failed', 'Pinterest did not return an authorization code.', 400, false);
  }

  var redirectUri = stateRecord.redirectUri || getWebAppRedirectUri_();
  var payload = {
    grant_type: 'authorization_code',
    code: String(code),
    redirect_uri: redirectUri
  };

  var tokenUrl = getPinterestApiBase_() + '/oauth/token';
  var res = UrlFetchApp.fetch(tokenUrl, {
    method: 'post',
    headers: {
      'Authorization': getPinterestBasicAuthHeader_(),
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    payload: buildFormEncoded_(payload),
    muteHttpExceptions: true
  });

  var status = res.getResponseCode();
  var body = parseJsonSafe_(res.getContentText());

  if (status < 200 || status >= 300 || !body || !body.access_token) {
    var msg = extractPinterestErrorMessage_(body, status);
    logSafe_('ERROR', 'Pinterest', 'OAuth code exchange failed', { status: status, apiCode: body && body.code });
    throw createApiError_('pinterest_auth_failed', 'Pinterest authentication failed: ' + msg, status, false);
  }

  var nowSec = Math.floor(Date.now() / 1000);
  var expiresIn = Number(body.expires_in) || 2592000; // Default 30 days
  var refreshExpiresIn = Number(body.refresh_token_expires_in) || 0;
  var refreshExpiresAt = Number(body.refresh_token_expires_at) || (refreshExpiresIn ? nowSec + refreshExpiresIn : 0);

  var tokenRecord = {
    accessToken: body.access_token,
    refreshToken: body.refresh_token || '',
    tokenType: body.token_type || 'bearer',
    scope: body.scope || PINTEREST_CONFIG.SCOPES,
    obtainedAt: nowSec,
    expiresAt: nowSec + expiresIn,
    refreshExpiresAt: refreshExpiresAt
  };

  withScriptLock_(function () {
    saveStoredTokens_('pinterest', tokenRecord);
  });

  // Immediately verify connectivity using boards:read (does NOT require user_accounts:read)
  var verification = verifyPinterestConnection_();
  if (!verification.connected) {
    clearStoredTokens_('pinterest');
    throw createApiError_(
      'pinterest_verify_failed',
      'Pinterest returned tokens, but verifying board access failed: ' + (verification.error || 'Unknown error'),
      401,
      false
    );
  }

  logSafe_('INFO', 'Pinterest', 'Connected successfully', {
    env: getPinterestEnv_(),
    scope: tokenRecord.scope,
    username: verification.username || ''
  });

  return {
    provider: 'pinterest',
    connected: true,
    username: verification.username || '',
    scope: tokenRecord.scope
  };
}

/**
 * Refreshes the Pinterest access token under ScriptLock using double-checked locking.
 * Returns the fresh token record.
 */
function refreshPinterestToken_(failedAccessToken) {
  return withScriptLock_(function () {
    var current = getStoredTokens_('pinterest');
    if (!current || !current.refreshToken) {
      throw createApiError_(
        'pinterest_token_expired',
        'Your Pinterest session has expired and no refresh token is available. Please reconnect Pinterest.',
        401,
        false
      );
    }

    var nowSec = Math.floor(Date.now() / 1000);
    // Double-checked lock: if another execution already refreshed while we waited, reuse it
    if (failedAccessToken && current.accessToken && current.accessToken !== failedAccessToken && current.expiresAt > nowSec + 60) {
      return current;
    }

    if (current.refreshExpiresAt && current.refreshExpiresAt <= nowSec) {
      clearStoredTokens_('pinterest');
      throw createApiError_(
        'pinterest_token_expired',
        'Your Pinterest refresh token has expired (60-day inactivity limit). Please reconnect your Pinterest account.',
        401,
        false
      );
    }

    var tokenUrl = getPinterestApiBase_() + '/oauth/token';
    var res = UrlFetchApp.fetch(tokenUrl, {
      method: 'post',
      headers: {
        'Authorization': getPinterestBasicAuthHeader_(),
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      payload: buildFormEncoded_({
        grant_type: 'refresh_token',
        refresh_token: current.refreshToken
      }),
      muteHttpExceptions: true
    });

    var status = res.getResponseCode();
    var body = parseJsonSafe_(res.getContentText());

    if (status < 200 || status >= 300 || !body || !body.access_token) {
      logSafe_('WARN', 'Pinterest', 'Token refresh failed', { status: status, apiCode: body && body.code });
      if (status === 400 || status === 401) {
        clearStoredTokens_('pinterest');
        throw createApiError_(
          'pinterest_auth_revoked',
          'Your Pinterest authorization has expired or been revoked. Please reconnect Pinterest.',
          401,
          false
        );
      }
      throw createApiError_(
        'pinterest_refresh_failed',
        'Could not refresh Pinterest session right now: ' + extractPinterestErrorMessage_(body, status),
        status,
        status === 429 || status >= 500
      );
    }

    var expiresIn = Number(body.expires_in) || 2592000;
    var nextRefreshExpiresAt = Number(body.refresh_token_expires_at) ||
      (body.refresh_token_expires_in ? nowSec + Number(body.refresh_token_expires_in) : current.refreshExpiresAt);

    var updated = {
      accessToken: body.access_token,
      refreshToken: body.refresh_token || current.refreshToken,
      tokenType: body.token_type || 'bearer',
      scope: body.scope || current.scope || PINTEREST_CONFIG.SCOPES,
      obtainedAt: nowSec,
      expiresAt: nowSec + expiresIn,
      refreshExpiresAt: nextRefreshExpiresAt
    };

    saveStoredTokens_('pinterest', updated);
    logSafe_('INFO', 'Pinterest', 'Access token refreshed successfully', { expiresIn: expiresIn });
    return updated;
  });
}

/**
 * Returns a valid Pinterest access token, refreshing proactively if near expiry.
 */
function getValidPinterestAccessToken_() {
  var tokens = getStoredTokens_('pinterest');
  if (!tokens || !tokens.accessToken) {
    throw createApiError_('pinterest_not_connected', 'Pinterest is not connected. Please connect your Pinterest account first.', 401, false);
  }
  var nowSec = Math.floor(Date.now() / 1000);
  if (tokens.expiresAt && tokens.expiresAt <= nowSec + PINTEREST_CONFIG.TOKEN_REFRESH_BUFFER_SEC) {
    if (tokens.refreshToken) {
      tokens = refreshPinterestToken_(tokens.accessToken);
    } else if (tokens.expiresAt <= nowSec) {
      clearStoredTokens_('pinterest');
      throw createApiError_('pinterest_token_expired', 'Pinterest access token expired. Please reconnect Pinterest.', 401, false);
    }
  }
  return tokens.accessToken;
}

/**
 * Performs an authenticated GET request against Pinterest API v5 with automatic
 * single refresh on 401 and normalized error handling.
 */
function pinterestApiRequest_(path, queryParams, allowRefresh) {
  var canRefresh = allowRefresh !== false;
  var accessToken = getValidPinterestAccessToken_();
  var url = getPinterestApiBase_() + path;

  if (queryParams) {
    var parts = [];
    Object.keys(queryParams).forEach(function (k) {
      var v = queryParams[k];
      if (v !== undefined && v !== null && String(v) !== '') {
        parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v)));
      }
    });
    if (parts.length > 0) {
      url += (url.indexOf('?') === -1 ? '?' : '&') + parts.join('&');
    }
  }

  var res;
  try {
    res = UrlFetchApp.fetch(url, {
      method: 'get',
      headers: {
        'Authorization': 'Bearer ' + accessToken,
        'Content-Type': 'application/json'
      },
      muteHttpExceptions: true
    });
  } catch (netErr) {
    logSafe_('ERROR', 'Pinterest', 'Network failure', { path: path, reason: netErr.message });
    throw createApiError_('pinterest_network_error', 'Network error while contacting Pinterest. Please try again.', 0, true);
  }

  var status = res.getResponseCode();
  var headers = res.getAllHeaders ? res.getAllHeaders() : {};
  var body = parseJsonSafe_(res.getContentText());

  if (status === 401 && canRefresh) {
    var tokens = getStoredTokens_('pinterest');
    if (tokens && tokens.refreshToken) {
      logSafe_('INFO', 'Pinterest', 'Received 401; attempting token refresh', { path: path });
      refreshPinterestToken_(accessToken);
      return pinterestApiRequest_(path, queryParams, false);
    }
    clearStoredTokens_('pinterest');
    throw createApiError_('pinterest_auth_revoked', 'Pinterest authorization expired or was revoked. Please reconnect Pinterest.', 401, false);
  }

  if (status === 401) {
    clearStoredTokens_('pinterest');
    throw createApiError_('pinterest_auth_revoked', 'Pinterest authentication failed. Please reconnect your account.', 401, false);
  }

  if (status === 403) {
    throw createApiError_('pinterest_forbidden', 'Pinterest denied access to this resource. Ensure boards:read and pins:read permissions are granted.', 403, false);
  }

  if (status === 404) {
    throw createApiError_('pinterest_not_found', 'The requested Pinterest board or resource could not be found.', 404, false);
  }

  if (status === 429) {
    var retryAfterMs = parseRetryAfterMs_(headers) || 15000;
    logSafe_('WARN', 'Pinterest', 'Rate limited', { path: path, retryAfterMs: retryAfterMs });
    var rateErr = createApiError_('pinterest_rate_limited', 'Pinterest rate limit reached. Waiting before retrying.', 429, true);
    rateErr.retryAfterMs = retryAfterMs;
    throw rateErr;
  }

  if (status < 200 || status >= 300) {
    var msg = extractPinterestErrorMessage_(body, status);
    logSafe_('ERROR', 'Pinterest', 'API error', { path: path, status: status, apiCode: body && body.code });
    throw createApiError_('pinterest_api_error', 'Pinterest API error: ' + msg, status, status >= 500);
  }

  if (body === null) {
    throw createApiError_('pinterest_invalid_response', 'Pinterest returned an unexpected non-JSON response.', status, true);
  }

  return body;
}

/**
 * Verifies Pinterest connection live using GET /v5/boards?page_size=1.
 * Strictly requires only boards:read.
 */
function verifyPinterestConnection_() {
  if (!isPinterestConfigured_()) {
    return {
      configured: false,
      connected: false,
      env: getPinterestEnv_(),
      error: 'Missing PINTEREST_CLIENT_ID or PINTEREST_CLIENT_SECRET in Script Properties.'
    };
  }
  var tokens = getStoredTokens_('pinterest');
  if (!tokens || !tokens.accessToken) {
    return {
      configured: true,
      connected: false,
      env: getPinterestEnv_(),
      error: ''
    };
  }

  try {
    var data = pinterestApiRequest_('/boards', { page_size: 1 }, true);
    var firstBoard = data && Array.isArray(data.items) && data.items.length > 0 ? data.items[0] : null;
    var existingMeta = getProviderMeta_('pinterest') || {};
    var username = (firstBoard && firstBoard.owner && firstBoard.owner.username) || existingMeta.username || '';
    var updatedMeta = {
      username: username,
      env: getPinterestEnv_(),
      verifiedAt: Date.now(),
      scope: tokens.scope || PINTEREST_CONFIG.SCOPES
    };
    saveProviderMeta_('pinterest', updatedMeta);

    var latestTokens = getStoredTokens_('pinterest') || tokens;
    return {
      configured: true,
      connected: true,
      env: getPinterestEnv_(),
      username: username,
      scope: latestTokens.scope || PINTEREST_CONFIG.SCOPES,
      expiresAt: latestTokens.expiresAt ? latestTokens.expiresAt * 1000 : null,
      verifiedAt: updatedMeta.verifiedAt
    };
  } catch (err) {
    return {
      configured: true,
      connected: false,
      env: getPinterestEnv_(),
      errorCode: err.code || 'pinterest_verify_error',
      error: err.message || 'Unable to verify Pinterest connection.'
    };
  }
}

/**
 * Returns non-secret Pinterest status (optionally verifying live against API).
 */
function getPinterestStatus_(verifyLive) {
  if (verifyLive) {
    return verifyPinterestConnection_();
  }
  if (!isPinterestConfigured_()) {
    return { configured: false, connected: false, env: getPinterestEnv_() };
  }
  var tokens = getStoredTokens_('pinterest');
  if (!tokens || !tokens.accessToken) {
    return { configured: true, connected: false, env: getPinterestEnv_() };
  }
  var meta = getProviderMeta_('pinterest') || {};
  return {
    configured: true,
    connected: true,
    env: getPinterestEnv_(),
    username: meta.username || '',
    scope: tokens.scope || PINTEREST_CONFIG.SCOPES,
    expiresAt: tokens.expiresAt ? tokens.expiresAt * 1000 : null,
    verifiedAt: meta.verifiedAt || null
  };
}

/**
 * Disconnects Pinterest: attempts best-effort revocation (note: Pinterest revoke API
 * requires 2FA on app owner account, returning error 1201 if disabled) and always
 * clears local tokens.
 */
function disconnectPinterest_() {
  var tokens = getStoredTokens_('pinterest');
  var revokedRemote = false;
  var note = '';

  if (tokens && isPinterestConfigured_()) {
    try {
      var authHeader = getPinterestBasicAuthHeader_();
      var revokeUrl = getPinterestApiBase_() + '/oauth/token/revoke';
      var list = [];
      if (tokens.refreshToken) list.push(tokens.refreshToken);
      if (tokens.accessToken) list.push(tokens.accessToken);

      var allOk = list.length > 0;
      for (var i = 0; i < list.length; i++) {
        var res = UrlFetchApp.fetch(revokeUrl, {
          method: 'post',
          headers: {
            'Authorization': authHeader,
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          payload: buildFormEncoded_({ token: list[i] }),
          muteHttpExceptions: true
        });
        var code = res.getResponseCode();
        if (code === 200) {
          continue;
        }
        allOk = false;
        var errBody = parseJsonSafe_(res.getContentText());
        if (errBody && Number(errBody.code) === 1201) {
          note = 'Local tokens removed. (Remote revocation requires 2FA on the Pinterest developer app owner account.)';
          break;
        }
      }
      revokedRemote = allOk;
    } catch (err) {
      logSafe_('WARN', 'Pinterest', 'Remote revoke attempt failed', { reason: err.message });
    }
  }

  withScriptLock_(function () {
    clearStoredTokens_('pinterest');
  });

  logSafe_('INFO', 'Pinterest', 'Disconnected', { revokedRemote: revokedRemote });
  return {
    provider: 'pinterest',
    connected: false,
    revokedRemote: revokedRemote,
    note: note || (revokedRemote ? 'Pinterest disconnected and tokens revoked.' : 'Pinterest disconnected and local tokens cleared.')
  };
}

/**
 * Lists boards accessible to the authenticated Pinterest account with pagination.
 */
function listPinterestBoards_(bookmark, pageSize) {
  var size = Math.min(Math.max(Number(pageSize) || PINTEREST_CONFIG.DEFAULT_BOARD_PAGE_SIZE, 1), PINTEREST_CONFIG.MAX_PAGE_SIZE);
  var params = { page_size: size };
  if (bookmark) {
    params.bookmark = String(bookmark);
  }

  var data = pinterestApiRequest_('/boards', params, true);
  var rawItems = Array.isArray(data.items) ? data.items : [];

  var boards = rawItems.map(function (b) {
    var media = b.media || {};
    var thumbs = Array.isArray(media.pin_thumbnail_urls) ? media.pin_thumbnail_urls.filter(isValidHttpUrl_) : [];
    var coverUrl = isValidHttpUrl_(media.image_cover_url) ? media.image_cover_url : (thumbs[0] || '');
    return {
      id: String(b.id || ''),
      name: String(b.name || 'Untitled Board'),
      description: String(b.description || ''),
      pinCount: typeof b.pin_count === 'number' ? b.pin_count : null,
      privacy: String(b.privacy || 'PUBLIC'),
      coverUrl: coverUrl,
      thumbnailUrls: thumbs.slice(0, 4),
      ownerUsername: b.owner && b.owner.username ? String(b.owner.username) : '',
      modifiedAt: b.board_pins_modified_at || b.created_at || null
    };
  }).filter(function (b) { return b.id !== ''; });

  return {
    boards: boards,
    bookmark: data.bookmark ? String(data.bookmark) : null,
    hasMore: Boolean(data.bookmark)
  };
}

/**
 * Lists pins on a specific Pinterest board with pagination and best-image-variant extraction.
 */
function listPinterestBoardPins_(boardId, bookmark, pageSize) {
  var cleanBoardId = String(boardId || '').trim();
  if (!/^\d+$/.test(cleanBoardId)) {
    throw createApiError_('invalid_board_id', 'Invalid Pinterest board ID.', 400, false);
  }

  var size = Math.min(Math.max(Number(pageSize) || PINTEREST_CONFIG.DEFAULT_PIN_PAGE_SIZE, 1), PINTEREST_CONFIG.MAX_PAGE_SIZE);
  var params = { page_size: size };
  if (bookmark) {
    params.bookmark = String(bookmark);
  }

  var data = pinterestApiRequest_('/boards/' + encodeURIComponent(cleanBoardId) + '/pins', params, true);
  var rawItems = Array.isArray(data.items) ? data.items : [];

  var pins = rawItems.map(function (p) {
    return normalizePinterestPin_(p, cleanBoardId);
  }).filter(function (p) { return p && p.id; });

  return {
    boardId: cleanBoardId,
    pins: pins,
    bookmark: data.bookmark ? String(data.bookmark) : null,
    hasMore: Boolean(data.bookmark)
  };
}

/**
 * Normalizes a Pinterest API v5 Pin object, preserving metadata and picking
 * the highest-resolution available image variant.
 */
function normalizePinterestPin_(rawPin, fallbackBoardId) {
  if (!rawPin || !rawPin.id) return null;

  var media = rawPin.media || {};
  var mediaType = String(media.media_type || '').toLowerCase();
  var best = selectBestImageVariant_(media.images);
  var preview = selectPreviewImageVariant_(media.images) || best;

  // Treat carousel/multi_images fallback if images object is empty
  if (!best && Array.isArray(media.items) && media.items.length > 0) {
    var firstItem = media.items[0];
    if (firstItem && firstItem.images) {
      best = selectBestImageVariant_(firstItem.images);
      preview = selectPreviewImageVariant_(firstItem.images) || best;
    }
  }

  var isVideo = mediaType === 'video';
  var isTransferableImage = Boolean(best && best.url && isValidHttpUrl_(best.url));

  return {
    id: String(rawPin.id),
    boardId: String(rawPin.board_id || fallbackBoardId || ''),
    title: String(rawPin.title || '').trim(),
    description: String(rawPin.description || rawPin.alt_text || '').trim(),
    sourceUrl: isValidHttpUrl_(rawPin.link) ? String(rawPin.link).trim() : '',
    imageUrl: best ? best.url : '',
    previewUrl: preview ? preview.url : (best ? best.url : ''),
    width: best ? best.width : 0,
    height: best ? best.height : 0,
    variantKey: best ? best.variantKey : '',
    mediaType: mediaType || (isTransferableImage ? 'image' : 'unknown'),
    isVideo: isVideo,
    isTransferable: isTransferableImage && !isVideo,
    dominantColor: rawPin.dominant_color || '',
    createdAt: rawPin.created_at || null
  };
}

/**
 * Selects the highest-resolution available image variant from Pinterest media.images.
 */
function selectBestImageVariant_(imagesMap) {
  if (!imagesMap || typeof imagesMap !== 'object') return null;

  var candidates = [];
  var keys = Object.keys(imagesMap);
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i];
    var variant = imagesMap[key];
    if (!variant || !isValidHttpUrl_(variant.url)) continue;

    var w = Number(variant.width) || 0;
    var h = Number(variant.height) || 0;
    var parsedKeyWidth = 0;
    var m = key.match(/^(\d+)x/i);
    if (m) parsedKeyWidth = Number(m[1]) || 0;

    var isOriginal = /original/i.test(key);
    var score = isOriginal ? 1e12 : (w * h > 0 ? w * h : parsedKeyWidth * parsedKeyWidth);

    candidates.push({
      variantKey: key,
      url: String(variant.url).trim(),
      width: w || parsedKeyWidth,
      height: h,
      score: score
    });
  }

  if (!candidates.length) return null;
  candidates.sort(function (a, b) {
    if (b.score !== a.score) return b.score - a.score;
    return b.width - a.width;
  });
  return candidates[0];
}

/**
 * Selects a crisp, fast-loading preview variant (prefers ~600x for masonry cards).
 */
function selectPreviewImageVariant_(imagesMap) {
  if (!imagesMap || typeof imagesMap !== 'object') return null;
  var preferred = ['600x', '400x300', '1200x', 'originals', '150x150'];
  for (var i = 0; i < preferred.length; i++) {
    var v = imagesMap[preferred[i]];
    if (v && isValidHttpUrl_(v.url)) {
      return {
        variantKey: preferred[i],
        url: String(v.url).trim(),
        width: Number(v.width) || 0,
        height: Number(v.height) || 0
      };
    }
  }
  return selectBestImageVariant_(imagesMap);
}

/**
 * Extracts a concise human-readable message from Pinterest API error payloads.
 */
function extractPinterestErrorMessage_(body, status) {
  if (body && typeof body === 'object') {
    if (body.message) return String(body.message);
    if (body.error_description) return String(body.error_description);
    if (body.error) return String(body.error);
  }
  return 'HTTP ' + status;
}

/**
 * Encodes an object as application/x-www-form-urlencoded.
 */
function buildFormEncoded_(obj) {
  return Object.keys(obj).map(function (k) {
    return encodeURIComponent(k) + '=' + encodeURIComponent(String(obj[k]));
  }).join('&');
}

/**
 * Parses JSON safely without throwing.
 */
function parseJsonSafe_(text) {
  if (!text || typeof text !== 'string') return null;
  try {
    return JSON.parse(text);
  } catch (err) {
    return null;
  }
}

/**
 * Creates a structured Error object with code, status, and retryable flag.
 */
function createApiError_(code, message, status, retryable) {
  var err = new Error(message);
  err.code = code;
  err.status = status || 0;
  err.retryable = Boolean(retryable);
  return err;
}

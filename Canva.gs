/**
 * Pin2Canva — Canva.gs
 * Canva Connect API OAuth 2.0 (with PKCE S256), atomic single-use refresh token rotation,
 * identity lookup, URL-based asset upload (primary), server-side binary upload fallback,
 * and asynchronous job-status polling.
 *
 * Verified against official Canva Developers SDK / REST API reference:
 * - Auth URL:          https://www.canva.com/api/oauth/authorize
 * - Token URL:         https://api.canva.com/rest/v1/oauth/token
 * - Revoke URL:        https://api.canva.com/rest/v1/oauth/revoke
 * - Current User:      GET  https://api.canva.com/rest/v1/users/me (10 req/min)
 * - User Profile:      GET  https://api.canva.com/rest/v1/users/me/profile (profile:read, 10 req/min)
 * - URL Asset Upload:  POST https://api.canva.com/rest/v1/url-asset-uploads (asset:write, 30 req/min)
 * - URL Upload Status: GET  https://api.canva.com/rest/v1/url-asset-uploads/{jobId} (asset:read, 180 req/min)
 * - Binary Upload:     POST https://api.canva.com/rest/v1/asset-uploads (asset:write, 30 req/min)
 * - Binary Status:     GET  https://api.canva.com/rest/v1/asset-uploads/{jobId} (asset:read, 180 req/min)
 *
 * Note: Canva refresh tokens are SINGLE-USE. Concurrent refreshes revoke the entire
 * token lineage, so every refresh runs strictly inside LockService with double-checked locking.
 */

var CANVA_CONFIG = Object.freeze({
  AUTH_URL: 'https://www.canva.com/api/oauth/authorize',
  API_BASE: 'https://api.canva.com/rest/v1',
  TOKEN_URL: 'https://api.canva.com/rest/v1/oauth/token',
  REVOKE_URL: 'https://api.canva.com/rest/v1/oauth/revoke',
  // asset:write alone does NOT grant asset:read, which is required to poll upload job status!
  BASE_SCOPES: 'asset:read asset:write',
  TOKEN_REFRESH_BUFFER_SEC: 300, // Refresh 5 minutes before expiry (tokens last ~4 hours)
  UPLOAD_MIN_INTERVAL_MS: 2100, // Respect 30 req/min POST upload rate limit with safety margin
  MAX_URL_ASSET_NAME_LEN: 255,
  MAX_BINARY_ASSET_NAME_LEN: 50,
  MAX_IMAGE_BYTES: 25 * 1024 * 1024, // Practical Apps Script UrlFetchApp safety cap (Canva allows 50 MB)
  MAX_SVG_BYTES: 3 * 1024 * 1024 // Canva SVG limit
});

var CANVA_SUPPORTED_IMAGE_TYPES = Object.freeze({
  'image/jpeg': true,
  'image/jpg': true,
  'image/png': true,
  'image/webp': true,
  'image/gif': true,
  'image/heic': true,
  'image/heif': true,
  'image/tiff': true,
  'image/svg+xml': true
});

/**
 * Returns the minimal Canva OAuth scope string.
 * Optionally includes profile:read ONLY if CANVA_INCLUDE_PROFILE=true is set in Script Properties.
 */
function getCanvaScopes_() {
  var includeProfile = getConfigProperty_(STORAGE_KEYS.CANVA_INCLUDE_PROFILE).toLowerCase() === 'true';
  return includeProfile ? (CANVA_CONFIG.BASE_SCOPES + ' profile:read') : CANVA_CONFIG.BASE_SCOPES;
}

/**
 * Checks whether Canva client credentials exist in Script Properties.
 */
function isCanvaConfigured_() {
  return Boolean(
    getConfigProperty_(STORAGE_KEYS.CANVA_CLIENT_ID) &&
    getConfigProperty_(STORAGE_KEYS.CANVA_CLIENT_SECRET)
  );
}

/**
 * Returns HTTP Basic Auth header for Canva OAuth token/revoke endpoints.
 */
function getCanvaBasicAuthHeader_() {
  var clientId = getConfigProperty_(STORAGE_KEYS.CANVA_CLIENT_ID);
  var clientSecret = getConfigProperty_(STORAGE_KEYS.CANVA_CLIENT_SECRET);
  if (!clientId || !clientSecret) {
    throw createApiError_('canva_not_configured', 'Canva Client ID or Client Secret is not configured in Script Properties.', 0, false);
  }
  return 'Basic ' + Utilities.base64Encode(clientId + ':' + clientSecret, Utilities.Charset.UTF_8);
}

/**
 * Builds a Canva OAuth 2.0 + PKCE (S256) authorization URL.
 * Stores code_verifier strictly server-side alongside a single-use CSRF state token.
 */
function buildCanvaAuthUrl_(redirectUri, ownerEmail) {
  var clientId = getConfigProperty_(STORAGE_KEYS.CANVA_CLIENT_ID);
  var clientSecret = getConfigProperty_(STORAGE_KEYS.CANVA_CLIENT_SECRET);
  if (!clientId || !clientSecret) {
    throw createApiError_(
      'canva_not_configured',
      'Canva credentials are missing. Add CANVA_CLIENT_ID and CANVA_CLIENT_SECRET in Apps Script Project Settings > Script Properties.',
      0,
      false
    );
  }
  if (!isValidHttpUrl_(redirectUri)) {
    throw createApiError_('invalid_redirect_uri', 'Web App URL is not available yet. Deploy the app as a Web App first (or set WEB_APP_URL in Script Properties).', 0, false);
  }

  var pkce = generatePkcePair_();
  var state = storeOAuthState_('canva', {
    redirectUri: redirectUri,
    codeVerifier: pkce.codeVerifier,
    ownerEmail: ownerEmail || ''
  });

  var params = [
    'code_challenge=' + encodeURIComponent(pkce.codeChallenge),
    'code_challenge_method=s256',
    'scope=' + encodeURIComponent(getCanvaScopes_()),
    'response_type=code',
    'client_id=' + encodeURIComponent(clientId),
    'state=' + encodeURIComponent(state),
    'redirect_uri=' + encodeURIComponent(redirectUri)
  ];

  return CANVA_CONFIG.AUTH_URL + '?' + params.join('&');
}

/**
 * Exchanges Canva authorization code + PKCE code_verifier for access and refresh tokens.
 */
function handleCanvaOAuthCallback_(code, stateRecord) {
  if (!code) {
    throw createApiError_('canva_auth_failed', 'Canva did not return an authorization code.', 400, false);
  }
  if (!stateRecord || !stateRecord.codeVerifier) {
    throw createApiError_('canva_auth_failed', 'Missing PKCE verifier for Canva authorization. Please start the connection again.', 400, false);
  }

  var redirectUri = stateRecord.redirectUri || getWebAppRedirectUri_();
  var res = UrlFetchApp.fetch(CANVA_CONFIG.TOKEN_URL, {
    method: 'post',
    headers: {
      'Authorization': getCanvaBasicAuthHeader_(),
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    payload: buildFormEncoded_({
      grant_type: 'authorization_code',
      code_verifier: stateRecord.codeVerifier,
      code: String(code),
      redirect_uri: redirectUri
    }),
    muteHttpExceptions: true
  });

  var status = res.getResponseCode();
  var body = parseJsonSafe_(res.getContentText());

  if (status < 200 || status >= 300 || !body || !body.access_token) {
    var msg = extractCanvaErrorMessage_(body, status);
    logSafe_('ERROR', 'Canva', 'OAuth code exchange failed', { status: status, apiCode: body && body.code });
    throw createApiError_('canva_auth_failed', 'Canva authentication failed: ' + msg, status, false);
  }

  var nowSec = Math.floor(Date.now() / 1000);
  var expiresIn = Number(body.expires_in) || 14400; // Default 4 hours
  var tokenRecord = {
    accessToken: body.access_token,
    refreshToken: body.refresh_token || '',
    tokenType: body.token_type || 'Bearer',
    scope: body.scope || getCanvaScopes_(),
    obtainedAt: nowSec,
    expiresAt: nowSec + expiresIn
  };

  withScriptLock_(function () {
    saveStoredTokens_('canva', tokenRecord);
  });

  // Verify scopes include asset:write and asset:read
  var grantedScope = String(tokenRecord.scope || '');
  if (grantedScope && (grantedScope.indexOf('asset:write') === -1 || grantedScope.indexOf('asset:read') === -1)) {
    logSafe_('WARN', 'Canva', 'Connected with missing asset scopes', { scope: grantedScope });
  }

  // Fetch and cache Canva account identity (user_id + team_id) for duplicate tracking
  var verification = verifyCanvaConnection_();
  if (!verification.connected) {
    clearStoredTokens_('canva');
    throw createApiError_(
      'canva_verify_failed',
      'Canva returned tokens, but verifying your account failed: ' + (verification.error || 'Unknown error'),
      401,
      false
    );
  }

  logSafe_('INFO', 'Canva', 'Connected successfully', {
    scope: tokenRecord.scope,
    hasUserId: Boolean(verification.userId)
  });

  return {
    provider: 'canva',
    connected: true,
    userId: verification.userId || '',
    teamId: verification.teamId || '',
    displayName: verification.displayName || '',
    scope: tokenRecord.scope
  };
}

/**
 * Atomically refreshes Canva's single-use refresh token inside ScriptLock.
 * Double-checked locking guarantees we never reuse an already-rotated refresh token.
 */
function refreshCanvaToken_(failedAccessToken) {
  return withScriptLock_(function () {
    var current = getStoredTokens_('canva');
    if (!current || !current.refreshToken) {
      throw createApiError_(
        'canva_token_expired',
        'Your Canva session expired and no refresh token is available. Please reconnect Canva.',
        401,
        false
      );
    }

    var nowSec = Math.floor(Date.now() / 1000);
    // Double-checked locking: reuse newly rotated token if another execution already refreshed it
    if (failedAccessToken && current.accessToken && current.accessToken !== failedAccessToken && current.expiresAt > nowSec + 60) {
      return current;
    }

    var res = UrlFetchApp.fetch(CANVA_CONFIG.TOKEN_URL, {
      method: 'post',
      headers: {
        'Authorization': getCanvaBasicAuthHeader_(),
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
      logSafe_('WARN', 'Canva', 'Token refresh failed', { status: status, apiCode: body && body.code });
      if (status === 400 || status === 401) {
        clearStoredTokens_('canva');
        throw createApiError_(
          'canva_auth_revoked',
          'Your Canva authorization has expired or been revoked. Please reconnect Canva.',
          401,
          false
        );
      }
      throw createApiError_(
        'canva_refresh_failed',
        'Could not refresh Canva session right now: ' + extractCanvaErrorMessage_(body, status),
        status,
        status === 429 || status >= 500
      );
    }

    var expiresIn = Number(body.expires_in) || 14400;
    var updated = {
      accessToken: body.access_token,
      // Canva always rotates refresh_token on refresh; persist the new one atomically!
      refreshToken: body.refresh_token || current.refreshToken,
      tokenType: body.token_type || 'Bearer',
      scope: body.scope || current.scope || getCanvaScopes_(),
      obtainedAt: nowSec,
      expiresAt: nowSec + expiresIn
    };

    saveStoredTokens_('canva', updated);
    logSafe_('INFO', 'Canva', 'Access token rotated successfully', { expiresIn: expiresIn });
    return updated;
  });
}

/**
 * Returns a valid Canva access token, refreshing proactively if near expiry.
 */
function getValidCanvaAccessToken_() {
  var tokens = getStoredTokens_('canva');
  if (!tokens || !tokens.accessToken) {
    throw createApiError_('canva_not_connected', 'Canva is not connected. Please connect your Canva account first.', 401, false);
  }
  var nowSec = Math.floor(Date.now() / 1000);
  if (tokens.expiresAt && tokens.expiresAt <= nowSec + CANVA_CONFIG.TOKEN_REFRESH_BUFFER_SEC) {
    if (tokens.refreshToken) {
      tokens = refreshCanvaToken_(tokens.accessToken);
    } else if (tokens.expiresAt <= nowSec) {
      clearStoredTokens_('canva');
      throw createApiError_('canva_token_expired', 'Canva access token expired. Please reconnect Canva.', 401, false);
    }
  }
  return tokens.accessToken;
}

/**
 * Executes an authenticated request against Canva Connect API with single refresh on 401.
 */
function canvaApiRequest_(method, path, options, allowRefresh) {
  var canRefresh = allowRefresh !== false;
  var opts = options || {};
  var accessToken = getValidCanvaAccessToken_();
  var url = CANVA_CONFIG.API_BASE + path;

  var headers = {
    'Authorization': 'Bearer ' + accessToken
  };
  if (opts.headers) {
    Object.keys(opts.headers).forEach(function (k) {
      headers[k] = opts.headers[k];
    });
  }

  var fetchParams = {
    method: method.toLowerCase(),
    headers: headers,
    muteHttpExceptions: true
  };
  if (opts.contentType) {
    fetchParams.contentType = opts.contentType;
  }
  if (opts.payload !== undefined) {
    fetchParams.payload = opts.payload;
  }

  var res;
  try {
    res = UrlFetchApp.fetch(url, fetchParams);
  } catch (netErr) {
    logSafe_('ERROR', 'Canva', 'Network failure', { path: path, reason: netErr.message });
    throw createApiError_('canva_network_error', 'Network error while contacting Canva. Please try again.', 0, true);
  }

  var status = res.getResponseCode();
  var respHeaders = res.getAllHeaders ? res.getAllHeaders() : {};
  var body = parseJsonSafe_(res.getContentText());

  if (status === 401 && canRefresh) {
    var tokens = getStoredTokens_('canva');
    if (tokens && tokens.refreshToken) {
      logSafe_('INFO', 'Canva', 'Received 401; rotating refresh token', { path: path });
      refreshCanvaToken_(accessToken);
      return canvaApiRequest_(method, path, options, false);
    }
    clearStoredTokens_('canva');
    throw createApiError_('canva_auth_revoked', 'Canva authorization expired or was revoked. Please reconnect Canva.', 401, false);
  }

  if (status === 401) {
    clearStoredTokens_('canva');
    throw createApiError_('canva_auth_revoked', 'Canva authentication failed. Please reconnect your account.', 401, false);
  }

  if (status === 429) {
    var retryAfterMs = parseRetryAfterMs_(respHeaders) || 15000;
    logSafe_('WARN', 'Canva', 'Rate limited', { path: path, retryAfterMs: retryAfterMs });
    var rateErr = createApiError_('canva_rate_limited', 'Canva rate limit reached. Waiting before retrying.', 429, true);
    rateErr.retryAfterMs = retryAfterMs;
    throw rateErr;
  }

  if (status === 403) {
    throw createApiError_(
      'canva_forbidden',
      'Canva denied access: ' + extractCanvaErrorMessage_(body, status) + ' (check asset:read and asset:write scopes).',
      403,
      false
    );
  }

  if (status < 200 || status >= 300) {
    var msg = extractCanvaErrorMessage_(body, status);
    var err = createApiError_(
      (body && body.code) || 'canva_api_error',
      'Canva API error: ' + msg,
      status,
      status >= 500
    );
    err.canvaCode = body && body.code ? String(body.code) : '';
    err.rawMessage = msg;
    throw err;
  }

  return body;
}

/**
 * Verifies Canva connection live via GET /rest/v1/users/me (and /users/me/profile if granted).
 */
function verifyCanvaConnection_() {
  if (!isCanvaConfigured_()) {
    return {
      configured: false,
      connected: false,
      error: 'Missing CANVA_CLIENT_ID or CANVA_CLIENT_SECRET in Script Properties.'
    };
  }
  var tokens = getStoredTokens_('canva');
  if (!tokens || !tokens.accessToken) {
    return { configured: true, connected: false, error: '' };
  }

  try {
    var me = canvaApiRequest_('GET', '/users/me', null, true);
    var teamUser = me && me.team_user ? me.team_user : {};
    var userId = String(teamUser.user_id || '');
    var teamId = String(teamUser.team_id || '');

    if (!userId) {
      throw createApiError_('canva_invalid_response', 'Canva did not return user identity details.', 500, false);
    }

    var latestTokens = getStoredTokens_('canva') || tokens;
    var existingMeta = getProviderMeta_('canva') || {};
    var displayName = existingMeta.userId === userId ? (existingMeta.displayName || '') : '';

    // Optional display name lookup only if profile:read scope is granted
    var hasProfileScope = String(latestTokens.scope || '').indexOf('profile:read') !== -1;
    if (hasProfileScope && !displayName) {
      try {
        var prof = canvaApiRequest_('GET', '/users/me/profile', null, false);
        if (prof && prof.profile && prof.profile.display_name) {
          displayName = String(prof.profile.display_name);
        }
      } catch (ignore) {
        // Non-critical: profile display name is optional
      }
    }

    var meta = {
      userId: userId,
      teamId: teamId,
      accountKey: userId + ':' + (teamId || 'personal'),
      displayName: displayName,
      scope: latestTokens.scope || getCanvaScopes_(),
      verifiedAt: Date.now()
    };
    saveProviderMeta_('canva', meta);

    return {
      configured: true,
      connected: true,
      userId: meta.userId,
      teamId: meta.teamId,
      accountKey: meta.accountKey,
      displayName: meta.displayName,
      scope: meta.scope,
      hasAssetRead: meta.scope.indexOf('asset:read') !== -1,
      hasAssetWrite: meta.scope.indexOf('asset:write') !== -1,
      expiresAt: latestTokens.expiresAt ? latestTokens.expiresAt * 1000 : null,
      verifiedAt: meta.verifiedAt
    };
  } catch (err) {
    return {
      configured: true,
      connected: false,
      errorCode: err.code || 'canva_verify_error',
      error: err.message || 'Unable to verify Canva connection.'
    };
  }
}

/**
 * Returns non-secret Canva status (optionally verifying live against API).
 */
function getCanvaStatus_(verifyLive) {
  if (verifyLive) {
    return verifyCanvaConnection_();
  }
  if (!isCanvaConfigured_()) {
    return { configured: false, connected: false };
  }
  var tokens = getStoredTokens_('canva');
  if (!tokens || !tokens.accessToken) {
    return { configured: true, connected: false };
  }
  var meta = getProviderMeta_('canva') || {};
  var scope = tokens.scope || meta.scope || getCanvaScopes_();
  return {
    configured: true,
    connected: Boolean(meta.userId || tokens.accessToken),
    userId: meta.userId || '',
    teamId: meta.teamId || '',
    accountKey: meta.accountKey || '',
    displayName: meta.displayName || '',
    scope: scope,
    hasAssetRead: scope.indexOf('asset:read') !== -1,
    hasAssetWrite: scope.indexOf('asset:write') !== -1,
    expiresAt: tokens.expiresAt ? tokens.expiresAt * 1000 : null,
    verifiedAt: meta.verifiedAt || null
  };
}

/**
 * Returns cached Canva account key (or verifies live once if missing).
 */
function getCanvaAccountKey_() {
  var meta = getProviderMeta_('canva');
  if (meta && meta.accountKey) {
    return meta.accountKey;
  }
  var verified = verifyCanvaConnection_();
  if (!verified.connected || !verified.accountKey) {
    throw createApiError_('canva_not_connected', 'Please connect your Canva account before transferring images.', 401, false);
  }
  return verified.accountKey;
}

/**
 * Revokes Canva token lineage and clears local tokens.
 */
function disconnectCanva_() {
  var tokens = getStoredTokens_('canva');
  var revokedRemote = false;

  if (tokens && isCanvaConfigured_()) {
    try {
      var tokenToRevoke = tokens.refreshToken || tokens.accessToken;
      if (tokenToRevoke) {
        var res = UrlFetchApp.fetch(CANVA_CONFIG.REVOKE_URL, {
          method: 'post',
          headers: {
            'Authorization': getCanvaBasicAuthHeader_(),
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          payload: buildFormEncoded_({ token: tokenToRevoke }),
          muteHttpExceptions: true
        });
        revokedRemote = res.getResponseCode() >= 200 && res.getResponseCode() < 300;
      }
    } catch (err) {
      logSafe_('WARN', 'Canva', 'Remote revoke attempt failed', { reason: err.message });
    }
  }

  withScriptLock_(function () {
    clearStoredTokens_('canva');
  });

  logSafe_('INFO', 'Canva', 'Disconnected', { revokedRemote: revokedRemote });
  return {
    provider: 'canva',
    connected: false,
    revokedRemote: revokedRemote,
    note: revokedRemote ? 'Canva disconnected and access revoked.' : 'Canva disconnected and local tokens cleared.'
  };
}

/* ============================================================================
 * Asset Upload APIs (URL-Based Primary + Binary Fallback)
 * ============================================================================ */

/**
 * Waits if needed to honor Canva's 30 req/min POST upload rate limit.
 */
function enforceCanvaUploadSpacing_() {
  var lastAt = getLastApiCallAt_('canva_upload_post');
  var elapsed = Date.now() - lastAt;
  if (lastAt > 0 && elapsed < CANVA_CONFIG.UPLOAD_MIN_INTERVAL_MS) {
    var waitMs = CANVA_CONFIG.UPLOAD_MIN_INTERVAL_MS - elapsed;
    Utilities.sleep(waitMs);
  }
  setLastApiCallAt_('canva_upload_post', Date.now());
}

/**
 * Primary method: creates an asynchronous URL-based asset upload job in Canva.
 * Endpoint: POST https://api.canva.com/rest/v1/url-asset-uploads
 */
function createCanvaUrlAssetUpload_(name, imageUrl) {
  if (!isValidHttpUrl_(imageUrl, 2048)) {
    throw createApiError_('invalid_image_url', 'Image URL is missing, invalid, or exceeds Canva\'s 2,048-character limit.', 400, false);
  }

  var safeName = buildAssetName_(name, '', CANVA_CONFIG.MAX_URL_ASSET_NAME_LEN);
  enforceCanvaUploadSpacing_();

  var body = canvaApiRequest_('POST', '/url-asset-uploads', {
    contentType: 'application/json',
    payload: JSON.stringify({
      name: safeName,
      url: String(imageUrl).trim()
    })
  }, true);

  return normalizeCanvaUploadJob_(body, 'url');
}

/**
 * Polls an asynchronous URL-based asset upload job.
 * Endpoint: GET https://api.canva.com/rest/v1/url-asset-uploads/{jobId}
 */
function getCanvaUrlAssetUploadJob_(jobId) {
  var body = canvaApiRequest_('GET', '/url-asset-uploads/' + encodeURIComponent(String(jobId)), null, true);
  return normalizeCanvaUploadJob_(body, 'url');
}

/**
 * Fallback method: fetches image bytes server-side from Pinterest CDN, validates
 * MIME type and file size, and uploads directly via POST /rest/v1/asset-uploads.
 * Note: Canva requires Asset-Upload-Metadata.name_base64 (unencoded name max 50 chars).
 */
function createCanvaBinaryAssetUpload_(name, pinId, imageUrl) {
  if (!isValidHttpUrl_(imageUrl, 2048)) {
    throw createApiError_('invalid_image_url', 'Image URL is missing or invalid.', 400, false);
  }

  var imgRes;
  try {
    imgRes = UrlFetchApp.fetch(String(imageUrl).trim(), {
      method: 'get',
      followRedirects: true,
      muteHttpExceptions: true,
      headers: {
        'Accept': 'image/jpeg,image/png,image/webp,image/gif,image/heic,image/tiff,image/*;q=0.8'
      }
    });
  } catch (err) {
    throw createApiError_('image_fetch_failed', 'Could not download image from Pinterest CDN for fallback upload.', 0, true);
  }

  var imgStatus = imgRes.getResponseCode();
  if (imgStatus === 404 || imgStatus === 403 || imgStatus === 410) {
    throw createApiError_('image_unavailable', 'Image is no longer publicly accessible (HTTP ' + imgStatus + ').', imgStatus, false);
  }
  if (imgStatus < 200 || imgStatus >= 300) {
    throw createApiError_('image_fetch_failed', 'Failed to retrieve image from Pinterest (HTTP ' + imgStatus + ').', imgStatus, imgStatus >= 500 || imgStatus === 429);
  }

  var blob = imgRes.getBlob();
  var headers = imgRes.getAllHeaders ? imgRes.getAllHeaders() : {};
  var rawContentType = String(headers['Content-Type'] || headers['content-type'] || blob.getContentType() || '').split(';')[0].trim().toLowerCase();

  if (rawContentType && !CANVA_SUPPORTED_IMAGE_TYPES[rawContentType]) {
    throw createApiError_(
      'unsupported_format',
      'Unsupported image format "' + rawContentType + '". Canva supports JPEG, PNG, HEIC, single-frame GIF, TIFF, single-frame WEBP, and SVG.',
      415,
      false
    );
  }

  var bytes = blob.getBytes();
  if (!bytes || bytes.length === 0) {
    throw createApiError_('image_empty', 'Downloaded image file is empty.', 400, false);
  }
  if (rawContentType === 'image/svg+xml' && bytes.length > CANVA_CONFIG.MAX_SVG_BYTES) {
    throw createApiError_('file_too_big', 'SVG file exceeds Canva\'s 3 MB size limit.', 413, false);
  }
  if (bytes.length > CANVA_CONFIG.MAX_IMAGE_BYTES) {
    throw createApiError_('file_too_big', 'Image exceeds the 25 MB server-side fallback limit.', 413, false);
  }

  // Canva /asset-uploads enforces max 50 unencoded chars in name_base64
  var shortName = buildAssetName_(name, pinId, CANVA_CONFIG.MAX_BINARY_ASSET_NAME_LEN);
  var nameBase64 = Utilities.base64Encode(shortName, Utilities.Charset.UTF_8);

  enforceCanvaUploadSpacing_();

  var body = canvaApiRequest_('POST', '/asset-uploads', {
    contentType: 'application/octet-stream',
    headers: {
      'Asset-Upload-Metadata': JSON.stringify({ name_base64: nameBase64 })
    },
    payload: bytes
  }, true);

  return normalizeCanvaUploadJob_(body, 'binary');
}

/**
 * Polls an asynchronous binary asset upload job.
 * Endpoint: GET https://api.canva.com/rest/v1/asset-uploads/{jobId}
 */
function getCanvaBinaryAssetUploadJob_(jobId) {
  var body = canvaApiRequest_('GET', '/asset-uploads/' + encodeURIComponent(String(jobId)), null, true);
  return normalizeCanvaUploadJob_(body, 'binary');
}

/**
 * Normalizes Canva's AssetUploadJob payload from either URL or binary endpoints.
 */
function normalizeCanvaUploadJob_(body, method) {
  var job = body && body.job ? body.job : null;
  if (!job || !job.id || !job.status) {
    throw createApiError_('canva_invalid_response', 'Canva returned an unexpected upload job response.', 500, true);
  }

  var result = {
    jobId: String(job.id),
    method: method,
    status: String(job.status), // 'in_progress' | 'success' | 'failed'
    assetId: '',
    assetName: '',
    thumbnailUrl: '',
    errorCode: '',
    errorMessage: ''
  };

  if (job.status === 'success' && job.asset) {
    result.assetId = String(job.asset.id || '');
    result.assetName = String(job.asset.name || '');
    if (job.asset.thumbnail && isValidHttpUrl_(job.asset.thumbnail.url)) {
      result.thumbnailUrl = String(job.asset.thumbnail.url);
    }
  } else if (job.status === 'failed' && job.error) {
    result.errorCode = String(job.error.code || 'import_failed');
    result.errorMessage = formatCanvaJobError_(result.errorCode, job.error.message);
  }

  return result;
}

/**
 * Maps Canva upload error codes to clear, user-friendly explanations.
 */
function formatCanvaJobError_(code, rawMsg) {
  switch (code) {
    case 'file_too_big':
      return 'Image exceeds Canva\'s maximum allowed file size (50 MB for raster images, 3 MB for SVG).';
    case 'fetch_failed':
      return 'Canva could not download the image directly from the URL' + (rawMsg ? ': ' + rawMsg : '.');
    case 'import_failed':
      return 'Canva rejected or could not process this image file (possibly animated/unsupported format or corrupted image)' + (rawMsg ? ': ' + rawMsg : '.');
    default:
      return rawMsg ? String(rawMsg) : 'Canva upload failed (' + code + ').';
  }
}

/**
 * Extracts a concise message from Canva API error responses.
 */
function extractCanvaErrorMessage_(body, status) {
  if (body && typeof body === 'object') {
    if (body.message) return String(body.message);
    if (body.error_description) return String(body.error_description);
    if (body.error) return typeof body.error === 'string' ? body.error : JSON.stringify(body.error);
  }
  return 'HTTP ' + status;
}

/**
 * Pin2Canva — Code.gs
 * Application entry point, HTML template routing, OAuth 2.0 callback handler,
 * access control checks, and client-callable server RPC endpoints.
 *
 * Deployment settings (Apps Script > Deploy > New deployment > Web app):
 * - Execute as: Me
 * - Who has access: Only myself
 */

/**
 * Main HTTP GET handler.
 * Handles both normal app loads and OAuth 2.0 callbacks from Pinterest and Canva.
 * Uses single-use server-stored CSRF `state` to identify the provider cleanly,
 * so the registered Redirect URI can be the exact clean Web App /exec URL.
 */
function doGet(e) {
  var params = (e && e.parameter) ? e.parameter : {};
  var flash = null;

  try {
    assertAuthorizedOwner_();
  } catch (authErr) {
    return HtmlService.createHtmlOutput(
      '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Pin2Canva — Access Denied</title>' +
      '<style>body{font-family:system-ui,sans-serif;background:#FAF7F4;color:#1F1C1A;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;}' +
      '.card{background:#fff;border-radius:16px;padding:32px;max-width:440px;box-shadow:0 8px 30px rgba(31,28,26,.08);text-align:center;}' +
      'h1{margin:0 0 12px;font-size:22px;}p{color:#665E58;line-height:1.5;margin:0;}</style></head>' +
      '<body><div class="card"><h1>Private Application</h1><p>Pin2Canva is restricted to its owner Google account.</p></div></body></html>'
    ).setTitle('Pin2Canva — Access Denied');
  }

  // OAuth 2.0 callback detection (error or authorization code + state)
  if (params.state && (params.code || params.error)) {
    flash = processOAuthCallback_(params);
  } else if (params.error && !params.state) {
    flash = {
      type: 'error',
      title: 'Authorization Cancelled',
      message: 'The OAuth callback was missing a valid security state parameter. Please try connecting again.'
    };
  }

  var template = HtmlService.createTemplateFromFile('Index');
  template.initialFlashJson = JSON.stringify(flash || null).replace(/</g, '\\u003c');
  template.webAppUrl = getWebAppRedirectUri_();

  return template.evaluate()
    .setTitle('Pin2Canva — Pinterest to Canva Transfer Studio')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT)
    .addMetaTag('viewport', 'width=device-width, initial-scale=1');
}

/**
 * HtmlService template helper to include Styles.html and JavaScript.html.
 */
function include(filename) {
  var allowed = {
    'Styles': true,
    'JavaScript': true
  };
  if (!allowed[filename]) {
    throw new Error('Unauthorized template include: ' + filename);
  }
  return HtmlService.createHtmlOutputFromFile(filename).getContent();
}

/**
 * Processes an incoming OAuth 2.0 callback from Pinterest or Canva.
 * Always validates and consumes single-use CSRF state before calling token endpoints.
 */
function processOAuthCallback_(params) {
  var state = String(params.state || '');
  var stateRecord = consumeOAuthState_(state);

  if (!stateRecord) {
    logSafe_('WARN', 'OAuth', 'Rejected invalid, expired, or replayed OAuth state');
    return {
      type: 'error',
      title: 'Authorization Session Expired',
      message: 'For your security, the authorization link expired or was already used. Please click Connect to try again.'
    };
  }

  var provider = stateRecord.provider;
  var providerLabel = provider === 'pinterest' ? 'Pinterest' : 'Canva';

  if (params.error) {
    var errorDesc = params.error_description ? String(params.error_description) : String(params.error);
    logSafe_('WARN', 'OAuth', providerLabel + ' authorization denied/failed', { error: params.error });
    return {
      type: 'warning',
      provider: provider,
      title: providerLabel + ' Not Connected',
      message: 'Authorization was cancelled or denied (' + errorDesc + ').'
    };
  }

  try {
    if (provider === 'pinterest') {
      var pRes = handlePinterestOAuthCallback_(params.code, stateRecord);
      return {
        type: 'success',
        provider: 'pinterest',
        title: 'Pinterest Connected',
        message: pRes.username
          ? 'Connected to Pinterest as @' + pRes.username + '. You can now browse your boards.'
          : 'Your Pinterest account is connected and ready. Browse your boards below.'
      };
    }

    if (provider === 'canva') {
      var cRes = handleCanvaOAuthCallback_(params.code, stateRecord);
      return {
        type: 'success',
        provider: 'canva',
        title: 'Canva Connected',
        message: cRes.displayName
          ? 'Connected to Canva as ' + cRes.displayName + '. You are ready to transfer images.'
          : 'Your Canva account is connected and ready to receive uploads.'
      };
    }

    throw new Error('Unknown OAuth provider.');
  } catch (err) {
    logSafe_('ERROR', 'OAuth', providerLabel + ' callback error', { code: err.code || 'unknown' });
    return {
      type: 'error',
      provider: provider,
      title: providerLabel + ' Connection Failed',
      message: err.message || 'Unable to complete authorization with ' + providerLabel + '.'
    };
  }
}

/**
 * Returns the deployed Web App redirect URI used for OAuth callbacks.
 * Uses WEB_APP_URL Script Property override if provided, otherwise ScriptApp.getService().getUrl().
 */
function getWebAppRedirectUri_() {
  var configured = getConfigProperty_(STORAGE_KEYS.WEB_APP_URL);
  if (configured) {
    return configured;
  }
  try {
    var url = ScriptApp.getService().getUrl();
    return url ? String(url).trim() : '';
  } catch (err) {
    return '';
  }
}

/**
 * Defense-in-depth owner verification for all server entry points.
 * Primary protection is deploying with Execute as: Me, Who has access: Only myself.
 */
function assertAuthorizedOwner_() {
  var allowedOwner = getConfigProperty_(STORAGE_KEYS.OWNER_EMAIL).toLowerCase();
  if (!allowedOwner) {
    return;
  }
  try {
    var activeEmail = (Session.getActiveUser().getEmail() || '').toLowerCase();
    var effectiveEmail = (Session.getEffectiveUser().getEmail() || '').toLowerCase();
    if (activeEmail && !safeStringEquals_(activeEmail, allowedOwner)) {
      throw createApiError_('unauthorized_owner', 'Access restricted to the configured owner account.', 403, false);
    }
    if (!activeEmail && effectiveEmail && !safeStringEquals_(effectiveEmail, allowedOwner)) {
      throw createApiError_('unauthorized_owner', 'Access restricted to the configured owner account.', 403, false);
    }
  } catch (err) {
    if (err && err.code === 'unauthorized_owner') throw err;
  }
}

/**
 * Wraps RPC handlers with owner check and safe error serialization.
 */
function runRpc_(fn) {
  assertAuthorizedOwner_();
  try {
    return {
      ok: true,
      data: fn()
    };
  } catch (err) {
    logSafe_('ERROR', 'RPC', err && err.message ? err.message : 'Unexpected server error', {
      code: err && err.code ? err.code : 'internal_error',
      status: err && err.status ? err.status : 0
    });
    return {
      ok: false,
      error: {
        code: (err && err.code) || 'internal_error',
        message: (err && err.message) || 'An unexpected error occurred.',
        status: (err && err.status) || 0,
        retryable: Boolean(err && err.retryable)
      }
    };
  }
}

/* ============================================================================
 * Public Client RPC Functions (called via google.script.run)
 * NEVER return client secrets, access tokens, or refresh tokens!
 * ============================================================================ */

/**
 * Hydrates initial application state in a single fast call on page load.
 */
function getBootstrapState() {
  return runRpc_(function () {
    return {
      redirectUri: getWebAppRedirectUri_(),
      config: {
        pinterestConfigured: isPinterestConfigured_(),
        pinterestEnv: getPinterestEnv_(),
        canvaConfigured: isCanvaConfigured_(),
        canvaScopes: getCanvaScopes_(),
        pinterestScopes: PINTEREST_CONFIG.SCOPES
      },
      connections: {
        pinterest: getPinterestStatus_(false),
        canva: getCanvaStatus_(false)
      },
      activeJob: getActiveTransferJob_(),
      duplicateStats: getDuplicateRegistryStats_(),
      history: getTransferHistoryList_()
    };
  });
}

/**
 * Checks connection status for both accounts.
 * When verifyLive is true, makes real lightweight API calls to Pinterest & Canva.
 */
function getConnectionStatus(verifyLive) {
  return runRpc_(function () {
    var live = Boolean(verifyLive);
    return {
      pinterest: getPinterestStatus_(live),
      canva: getCanvaStatus_(live),
      duplicateStats: getDuplicateRegistryStats_()
    };
  });
}

/**
 * Generates an OAuth 2.0 authorization URL for 'pinterest' or 'canva'.
 */
function startOAuthFlow(provider) {
  return runRpc_(function () {
    var redirectUri = getWebAppRedirectUri_();
    var ownerEmail = '';
    try {
      ownerEmail = Session.getActiveUser().getEmail() || '';
    } catch (ignore) {
      ownerEmail = '';
    }

    if (provider === 'pinterest') {
      return {
        provider: 'pinterest',
        authUrl: buildPinterestAuthUrl_(redirectUri, ownerEmail),
        redirectUri: redirectUri
      };
    }
    if (provider === 'canva') {
      return {
        provider: 'canva',
        authUrl: buildCanvaAuthUrl_(redirectUri, ownerEmail),
        redirectUri: redirectUri
      };
    }
    throw createApiError_('invalid_provider', 'Unsupported provider specified.', 400, false);
  });
}

/**
 * Disconnects and clears stored credentials for 'pinterest' or 'canva'.
 */
function disconnectAccount(provider) {
  return runRpc_(function () {
    if (provider === 'pinterest') return disconnectPinterest_();
    if (provider === 'canva') return disconnectCanva_();
    throw createApiError_('invalid_provider', 'Unsupported provider specified.', 400, false);
  });
}

/**
 * Lists accessible Pinterest boards (paginated).
 */
function getPinterestBoards(bookmark, pageSize) {
  return runRpc_(function () {
    return listPinterestBoards_(bookmark, pageSize);
  });
}

/**
 * Lists pins for a Pinterest board (paginated) and annotates known duplicates
 * when Canva is connected.
 */
function getBoardPins(boardId, bookmark, pageSize) {
  return runRpc_(function () {
    var result = listPinterestBoardPins_(boardId, bookmark, pageSize);
    var dupMap = {};
    try {
      var canvaMeta = getProviderMeta_('canva');
      if (canvaMeta && canvaMeta.accountKey && result.pins.length > 0) {
        var ids = result.pins.map(function (p) { return p.id; });
        dupMap = getDuplicateMapForPins_(canvaMeta.accountKey, ids);
      }
    } catch (ignore) {
      // Duplicate lookup is non-fatal when browsing boards without Canva connected
    }

    result.pins = result.pins.map(function (p) {
      var dup = dupMap[p.id];
      p.alreadyTransferred = Boolean(dup);
      p.transferredAt = dup ? dup.transferredAt : null;
      p.canvaAssetId = dup ? dup.assetId : '';
      return p;
    });

    return result;
  });
}

/**
 * Starts a new transfer job ('entire_board' or 'selected_pins').
 */
function createTransferJob(request) {
  return runRpc_(function () {
    return createTransferJob_(request);
  });
}

/**
 * Advances the active transfer job by one bounded execution batch.
 */
function stepTransferJob(jobId) {
  return runRpc_(function () {
    return stepTransferJob_(jobId);
  });
}

/**
 * Gracefully cancels an active transfer job.
 */
function cancelTransferJob(jobId) {
  return runRpc_(function () {
    return cancelTransferJob_(jobId);
  });
}

/**
 * Re-queues retryable failed items inside the current transfer job.
 */
function retryFailedTransferItems(jobId) {
  return runRpc_(function () {
    return retryFailedTransferItems_(jobId);
  });
}

/**
 * Fetches current transfer job status snapshot.
 */
function getTransferJobStatus() {
  return runRpc_(function () {
    return {
      activeJob: getActiveTransferJob_(),
      duplicateStats: getDuplicateRegistryStats_(),
      history: getTransferHistoryList_()
    };
  });
}

/**
 * Clears the completed/cancelled transfer job from the active panel.
 */
function dismissTransferJob() {
  return runRpc_(function () {
    return dismissTransferJob_();
  });
}

/**
 * Clears duplicate-transfer tracking history.
 */
function clearDuplicateHistory() {
  return runRpc_(function () {
    clearDuplicateRegistry_();
    return {
      duplicateStats: getDuplicateRegistryStats_()
    };
  });
}

/* ============================================================================
 * Editor Diagnostic Helpers (run manually from Apps Script Editor if desired)
 * ============================================================================ */

/**
 * Prints a safe, secret-free configuration diagnostic report to the Execution Log.
 */
function checkConfiguration() {
  var report = {
    webAppUrl: getWebAppRedirectUri_() || '(Not deployed yet — deploy as Web App first)',
    pinterestConfigured: isPinterestConfigured_(),
    pinterestEnv: getPinterestEnv_(),
    pinterestConnected: getPinterestStatus_(false).connected,
    canvaConfigured: isCanvaConfigured_(),
    canvaScopes: getCanvaScopes_(),
    canvaConnected: getCanvaStatus_(false).connected,
    ownerEmailRestricted: Boolean(getConfigProperty_(STORAGE_KEYS.OWNER_EMAIL)),
    duplicateEntries: getDuplicateRegistryStats_().totalEntries
  };
  Logger.log(JSON.stringify(report, null, 2));
  return report;
}

/**
 * Pin2Canva — Transfer.gs
 * Resumable, batched Pinterest-to-Canva transfer orchestrator with duplicate prevention,
 * URL-based asset upload (primary), automatic server-side binary fallback, asynchronous
 * job polling, bounded retries, rate-limit pacing, cancellation, and progress reporting.
 *
 * Designed specifically for Google Apps Script execution-time limits:
 * - Each call to stepTransferJob_() processes work within a ~20s budget and persists
 *   progress to sharded Script Properties so transfers resume seamlessly if interrupted.
 * - A lease token prevents concurrent tabs from double-uploading the same pin.
 */

var TRANSFER_CONFIG = Object.freeze({
  STEP_TIME_BUDGET_MS: 20000, // Keep each RPC fast and safely under GAS 6-min limit
  LEASE_TTL_MS: 45000, // Expire stale leases so interrupted jobs can resume
  MAX_RETRIES: 3,
  MAX_POLL_ATTEMPTS: 24, // Stop polling stuck async jobs after ~24 checks (~2 min+)
  BASE_RETRY_BACKOFF_MS: 4000,
  COLLECT_PAGE_SIZE: 100,
  MAX_JOB_ITEMS: 400 // Practical ceiling inside Script Properties 500 KB total budget
});

var TRANSFER_STATUS = Object.freeze({
  WAITING: 'waiting',
  UPLOADING: 'uploading',
  PROCESSING: 'processing',
  COMPLETED: 'completed',
  FAILED: 'failed',
  SKIPPED: 'skipped'
});

/**
 * Starts a new transfer job in either 'entire_board' (Mode A) or 'selected_pins' (Mode B).
 */
function createTransferJob_(request) {
  if (!request || typeof request !== 'object') {
    throw createApiError_('invalid_request', 'Transfer request payload is missing.', 400, false);
  }

  var mode = request.mode === 'entire_board' ? 'entire_board' : 'selected_pins';
  var skipDuplicates = request.skipDuplicates !== false; // Default: skip duplicates
  var allowBinaryFallback = request.allowBinaryFallback !== false; // Default: enable fallback

  // Ensure both integrations are genuinely connected before creating a transfer job
  var pinStatus = getPinterestStatus_(false);
  if (!pinStatus.connected) {
    throw createApiError_('pinterest_not_connected', 'Please connect your Pinterest account before starting a transfer.', 401, false);
  }
  var canvaStatus = getCanvaStatus_(false);
  if (!canvaStatus.connected) {
    throw createApiError_('canva_not_connected', 'Please connect your Canva account before starting a transfer.', 401, false);
  }

  var canvaAccountKey = getCanvaAccountKey_();

  return withScriptLock_(function () {
    var existing = loadTransferJob_();
    if (existing && isJobActive_(existing.phase) && !request.replaceActive) {
      var activeCounts = computeJobSummary_(existing);
      if (activeCounts.processing > 0 || activeCounts.waiting > 0 || existing.phase === 'collecting') {
        throw createApiError_(
          'transfer_in_progress',
          'A transfer job is already active. Resume, cancel, or dismiss it before starting a new transfer.',
          409,
          false
        );
      }
    }

    var jobId = 'tx_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
    var boardId = String(request.boardId || '').trim();
    var boardName = String(request.boardName || '').trim();

    var job = {
      jobId: jobId,
      mode: mode,
      boardId: boardId,
      boardName: boardName,
      canvaAccountKey: canvaAccountKey,
      skipDuplicates: skipDuplicates,
      allowBinaryFallback: allowBinaryFallback,
      phase: mode === 'entire_board' ? 'collecting' : 'transferring',
      bookmark: null,
      pagesCollected: 0,
      cancelRequested: false,
      truncatedByLimit: false,
      lastError: '',
      leaseToken: '',
      leaseExpiresAt: 0,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      completedAt: null,
      items: []
    };

    if (mode === 'entire_board') {
      if (!/^\d+$/.test(boardId)) {
        throw createApiError_('invalid_board_id', 'Please select a valid Pinterest board to transfer.', 400, false);
      }
    } else {
      var rawPins = Array.isArray(request.pins) ? request.pins : [];
      if (rawPins.length === 0) {
        throw createApiError_('no_pins_selected', 'Please select at least one pin to transfer.', 400, false);
      }
      if (rawPins.length > TRANSFER_CONFIG.MAX_JOB_ITEMS) {
        throw createApiError_(
          'too_many_pins',
          'Please transfer up to ' + TRANSFER_CONFIG.MAX_JOB_ITEMS + ' pins per job to stay within Google Apps Script storage limits.',
          400,
          false
        );
      }

      var pinIds = rawPins.map(function (p) { return String(p.id || ''); }).filter(Boolean);
      var dupMap = getDuplicateMapForPins_(canvaAccountKey, pinIds);
      var seenIds = {};

      for (var i = 0; i < rawPins.length; i++) {
        var rp = rawPins[i];
        var pid = String(rp && rp.id ? rp.id : '').trim();
        if (!pid || seenIds[pid]) continue;
        seenIds[pid] = true;

        var item = buildTransferItem_(rp, boardId, dupMap[pid], skipDuplicates);
        job.items.push(item);
      }

      if (job.items.length === 0) {
        throw createApiError_('no_valid_pins', 'No valid pins were found in your selection.', 400, false);
      }
      if (job.items.every(isItemTerminal_)) {
        job.phase = 'done';
        job.completedAt = Date.now();
      }
    }

    saveTransferJob_(job);
    if (job.phase === 'done') {
      appendTransferHistoryLocked_(buildHistoryEntry_(job));
    }

    logSafe_('INFO', 'Transfer', 'Created transfer job', {
      jobId: job.jobId,
      mode: job.mode,
      boardId: job.boardId,
      itemCount: job.items.length,
      skipDuplicates: job.skipDuplicates
    });

    return serializeJobForClient_(job);
  });
}

/**
 * Builds a compact queue item (optimized for Script Properties chunk storage).
 */
function buildTransferItem_(pin, fallbackBoardId, dupRecord, skipDuplicates) {
  var id = String(pin.id || '').trim();
  var title = buildAssetName_(pin.title || pin.description || '', id, 120);
  var imageUrl = String(pin.imageUrl || '').trim();
  var isVideo = Boolean(pin.isVideo) || String(pin.mediaType || '').toLowerCase() === 'video';
  var isDup = Boolean(dupRecord && dupRecord.assetId);

  var item = {
    id: id,
    b: String(pin.boardId || fallbackBoardId || ''),
    t: title,
    u: imageUrl,
    p: String(pin.previewUrl || imageUrl || '').slice(0, 500),
    s: TRANSFER_STATUS.WAITING, // waiting | uploading | processing | completed | failed | skipped
    m: 'url', // 'url' | 'binary'
    fb: false, // binary fallback already attempted?
    at: 0, // upload submission attempts
    pa: 0, // job poll attempts
    cj: '', // Canva async job ID
    ai: '', // Canva confirmed asset ID
    d: isDup, // duplicate flag
    ec: '', // error code
    em: '', // human-readable error message
    nr: 0 // nextRetryAt ms
  };

  if (isDup && skipDuplicates) {
    item.s = TRANSFER_STATUS.SKIPPED;
    item.ai = String(dupRecord.assetId || '');
    item.em = 'Already transferred to this Canva account (skipped).';
    return item;
  }

  if (isVideo) {
    item.s = TRANSFER_STATUS.FAILED;
    item.ec = 'video_pin_unsupported';
    item.em = 'Video pin skipped: Pin2Canva transfers image pins only.';
    return item;
  }

  if (!isValidHttpUrl_(imageUrl, 2048)) {
    item.s = TRANSFER_STATUS.FAILED;
    item.ec = 'invalid_image_url';
    item.em = 'No valid publicly accessible image URL was available for this pin.';
    return item;
  }

  return item;
}

/**
 * Executes one bounded step of the active transfer job (collecting pins, polling
 * processing Canva jobs, and submitting waiting items while honoring rate limits).
 */
function stepTransferJob_(jobId) {
  var startTime = Date.now();
  var leaseToken = 'lease_' + startTime + '_' + Math.random().toString(36).slice(2, 8);

  // Acquire job + lease atomically
  var job = withScriptLock_(function () {
    var current = loadTransferJob_();
    if (!current || (jobId && current.jobId !== jobId)) {
      throw createApiError_('job_not_found', 'No matching transfer job was found.', 404, false);
    }
    if (!isJobActive_(current.phase)) {
      return { alreadyDone: true, job: current };
    }
    if (current.leaseToken && current.leaseExpiresAt > Date.now()) {
      throw createApiError_('job_busy', 'Transfer step is already running in another request. Retrying shortly.', 409, true);
    }
    current.leaseToken = leaseToken;
    current.leaseExpiresAt = Date.now() + TRANSFER_CONFIG.LEASE_TTL_MS;
    saveTransferJob_(current);
    return { alreadyDone: false, job: current };
  });

  if (job.alreadyDone) {
    return serializeJobForClient_(job.job);
  }

  job = job.job;
  var authFatal = null;

  try {
    // Phase 1: Collect all pins across pagination for 'entire_board' mode
    if (job.phase === 'collecting') {
      if (job.cancelRequested) {
        job.phase = 'cancelled';
        job.completedAt = Date.now();
      } else {
        collectBoardPinsStep_(job);
      }
      persistWithLease_(job, leaseToken, false);
      if (job.phase === 'cancelled' || job.phase === 'done') {
        appendTransferHistory_(buildHistoryEntry_(job));
        return serializeJobForClient_(job);
      }
    }

    // Phase 2: Poll processing jobs and submit waiting uploads within step time budget
    while (job.phase === 'transferring' && (Date.now() - startTime) < TRANSFER_CONFIG.STEP_TIME_BUDGET_MS) {
      // Refresh cancel flag from storage before each iteration
      var latestMeta = getJsonProperty_(STORAGE_KEYS.TX_META, null);
      if (latestMeta && latestMeta.jobId === job.jobId && latestMeta.cancelRequested) {
        job.cancelRequested = true;
      }

      var progressed = false;

      // 2a. Poll all currently 'processing' Canva jobs (honest final status verification)
      for (var i = 0; i < job.items.length; i++) {
        if ((Date.now() - startTime) >= TRANSFER_CONFIG.STEP_TIME_BUDGET_MS) break;
        var item = job.items[i];
        if (item.s !== TRANSFER_STATUS.PROCESSING || !item.cj) continue;

        progressed = true;
        try {
          var pollRes = item.m === 'binary'
            ? getCanvaBinaryAssetUploadJob_(item.cj)
            : getCanvaUrlAssetUploadJob_(item.cj);
          applyCanvaJobOutcome_(job, item, pollRes);
        } catch (pollErr) {
          if (isAuthError_(pollErr)) {
            authFatal = pollErr;
            break;
          }
          if (pollErr.code === 'canva_rate_limited') {
            item.nr = Date.now() + (pollErr.retryAfterMs || 10000);
            job.lastError = pollErr.message;
            break;
          }
          item.pa = (item.pa || 0) + 1;
          if (!pollErr.retryable || item.pa >= TRANSFER_CONFIG.MAX_POLL_ATTEMPTS) {
            item.s = TRANSFER_STATUS.FAILED;
            item.ec = pollErr.code || 'poll_failed';
            item.em = 'Unable to verify upload status: ' + pollErr.message;
          }
        }
      }

      if (authFatal) {
        job.phase = 'paused';
        job.lastError = authFatal.message;
        break;
      }

      // 2b. If cancellation requested, stop submitting new items once in-flight polls settle
      if (job.cancelRequested) {
        var remainingProcessing = countByStatus_(job.items, TRANSFER_STATUS.PROCESSING);
        if (remainingProcessing === 0) {
          job.phase = 'cancelled';
          job.completedAt = Date.now();
          break;
        }
        persistWithLease_(job, leaseToken, true);
        Utilities.sleep(1500);
        continue;
      }

      // 2c. Pick next ready 'waiting' item to submit to Canva
      var now = Date.now();
      var nextItem = null;
      var earliestRetryAt = 0;

      for (var j = 0; j < job.items.length; j++) {
        var candidate = job.items[j];
        if (candidate.s !== TRANSFER_STATUS.WAITING) continue;
        if (candidate.nr && candidate.nr > now) {
          if (!earliestRetryAt || candidate.nr < earliestRetryAt) {
            earliestRetryAt = candidate.nr;
          }
          continue;
        }
        nextItem = candidate;
        break;
      }

      if (nextItem) {
        progressed = true;
        nextItem.s = TRANSFER_STATUS.UPLOADING;
        nextItem.at = (nextItem.at || 0) + 1;
        nextItem.ec = '';
        nextItem.em = '';
        persistWithLease_(job, leaseToken, true);

        try {
          var uploadRes = nextItem.m === 'binary'
            ? createCanvaBinaryAssetUpload_(nextItem.t, nextItem.id, nextItem.u)
            : createCanvaUrlAssetUpload_(nextItem.t, nextItem.u);

          nextItem.cj = uploadRes.jobId;
          nextItem.pa = 0;
          applyCanvaJobOutcome_(job, nextItem, uploadRes);
        } catch (upErr) {
          if (isAuthError_(upErr)) {
            nextItem.s = TRANSFER_STATUS.WAITING;
            nextItem.at = Math.max(0, nextItem.at - 1);
            authFatal = upErr;
            job.phase = 'paused';
            job.lastError = upErr.message;
            break;
          }
          handleUploadSubmissionError_(job, nextItem, upErr);
        }

        persistWithLease_(job, leaseToken, true);
      }

      // 2d. Check overall completion
      var stillProcessing = countByStatus_(job.items, TRANSFER_STATUS.PROCESSING);
      var stillWaiting = countByStatus_(job.items, TRANSFER_STATUS.WAITING);

      if (stillProcessing === 0 && stillWaiting === 0) {
        job.phase = 'done';
        job.completedAt = Date.now();
        job.lastError = '';
        break;
      }

      // Sleep briefly if we're waiting on async polls or short retry cooldown within the step budget
      if (!nextItem && (stillProcessing > 0 || earliestRetryAt > 0)) {
        var waitNeeded = stillProcessing > 0 ? 1500 : (earliestRetryAt - Date.now());
        if (stillProcessing === 0 && waitNeeded > 10000) {
          break;
        }
        var remainingBudget = TRANSFER_CONFIG.STEP_TIME_BUDGET_MS - (Date.now() - startTime);
        if (remainingBudget < 2000) break;
        var sleepMs = Math.min(Math.max(waitNeeded, 250), 3000, remainingBudget);
        if (sleepMs > 0) Utilities.sleep(sleepMs);
      } else if (!progressed) {
        break;
      }
    }
  } finally {
    // Always release lease on exit and save latest state
    try {
      persistWithLease_(job, leaseToken, false);
      if (job.phase === 'done' || job.phase === 'cancelled') {
        appendTransferHistory_(buildHistoryEntry_(job));
      }
    } catch (saveErr) {
      logSafe_('ERROR', 'Transfer', 'Failed persisting job state', { jobId: job.jobId, reason: saveErr.message });
    }
  }

  return serializeJobForClient_(job);
}

/**
 * Fetches one page of pins for 'entire_board' transfer mode and queues them.
 */
function collectBoardPinsStep_(job) {
  try {
    var page = listPinterestBoardPins_(job.boardId, job.bookmark, TRANSFER_CONFIG.COLLECT_PAGE_SIZE);
    var pins = page.pins || [];

    var existingIds = {};
    for (var k = 0; k < job.items.length; k++) {
      existingIds[job.items[k].id] = true;
    }

    var pinIds = pins.map(function (p) { return p.id; });
    var dupMap = getDuplicateMapForPins_(job.canvaAccountKey, pinIds);

    for (var i = 0; i < pins.length; i++) {
      var p = pins[i];
      if (!p || !p.id || existingIds[p.id]) continue;
      if (job.items.length >= TRANSFER_CONFIG.MAX_JOB_ITEMS) {
        job.truncatedByLimit = true;
        job.bookmark = null;
        break;
      }
      existingIds[p.id] = true;
      job.items.push(buildTransferItem_(p, job.boardId, dupMap[p.id], job.skipDuplicates));
    }

    job.pagesCollected = (job.pagesCollected || 0) + 1;
    job.bookmark = page.bookmark || null;

    if (!job.bookmark || job.truncatedByLimit) {
      if (job.items.length === 0) {
        job.phase = 'done';
        job.completedAt = Date.now();
        job.lastError = 'This board has no pins to transfer.';
      } else if (job.items.every(isItemTerminal_)) {
        job.phase = 'done';
        job.completedAt = Date.now();
      } else {
        job.phase = 'transferring';
      }
    }
  } catch (err) {
    if (isAuthError_(err)) {
      job.phase = 'paused';
      job.lastError = err.message;
      return;
    }
    if (err.code === 'pinterest_rate_limited') {
      job.lastError = err.message;
      return;
    }
    // Fatal board error (missing board / forbidden)
    job.phase = 'paused';
    job.lastError = err.message;
  }
}

/**
 * Applies Canva's job response to a transfer item.
 * Only marks COMPLETED and records duplicate when job.status === 'success' AND assetId exists.
 */
function applyCanvaJobOutcome_(job, item, res) {
  if (res.status === 'success') {
    if (!res.assetId) {
      item.s = TRANSFER_STATUS.FAILED;
      item.ec = 'missing_asset_id';
      item.em = 'Canva returned success without confirming an asset ID.';
      return;
    }
    item.s = TRANSFER_STATUS.COMPLETED;
    item.ai = res.assetId;
    item.ec = '';
    item.em = '';
    item.nr = 0;
    // Record confirmed transfer in duplicate registry
    recordCompletedTransfer_(job.canvaAccountKey, item.id, {
      assetId: res.assetId,
      boardId: item.b
    });
    return;
  }

  if (res.status === 'failed') {
    // If URL-based upload failed to fetch from Pinterest CDN, try secure server-side binary fallback once!
    if (res.errorCode === 'fetch_failed' && item.m === 'url' && !item.fb && job.allowBinaryFallback) {
      logSafe_('INFO', 'Transfer', 'URL upload fetch_failed; falling back to binary upload', { pinId: item.id });
      item.m = 'binary';
      item.fb = true;
      item.cj = '';
      item.at = 0;
      item.pa = 0;
      item.s = TRANSFER_STATUS.WAITING;
      item.nr = 0;
      item.em = 'Direct URL fetch failed; retrying via server-side upload.';
      return;
    }

    item.s = TRANSFER_STATUS.FAILED;
    item.ec = res.errorCode || 'import_failed';
    item.em = res.errorMessage || 'Canva rejected this image.';
    item.nr = 0;
    return;
  }

  // Still processing
  item.s = TRANSFER_STATUS.PROCESSING;
  item.pa = (item.pa || 0) + 1;
  if (item.pa >= TRANSFER_CONFIG.MAX_POLL_ATTEMPTS) {
    item.s = TRANSFER_STATUS.FAILED;
    item.ec = 'poll_timeout';
    item.em = 'Upload job is still processing in Canva after extended polling. Check your Canva Uploads library before retrying.';
  }
}

/**
 * Classifies upload submission errors into fallback, bounded retry, or permanent failure.
 */
function handleUploadSubmissionError_(job, item, err) {
  var code = err.code || 'upload_error';
  var msg = err.message || 'Upload request failed.';

  // Canva returns 400 invalid_request if an asset upload for the exact URL already exists
  if (err.status === 400 && /already exists/i.test(String(err.rawMessage || msg))) {
    if (job.skipDuplicates) {
      item.s = TRANSFER_STATUS.SKIPPED;
      item.ec = 'already_exists';
      item.em = 'An upload for this exact image URL already exists in Canva.';
      return;
    }
    if (item.m === 'url' && !item.fb && job.allowBinaryFallback) {
      item.m = 'binary';
      item.fb = true;
      item.at = 0;
      item.s = TRANSFER_STATUS.WAITING;
      item.nr = 0;
      return;
    }
  }

  // Rate limit: back off and retry up to MAX_RETRIES
  if (code === 'canva_rate_limited' || err.status === 429) {
    if (item.at < TRANSFER_CONFIG.MAX_RETRIES) {
      item.s = TRANSFER_STATUS.WAITING;
      item.nr = Date.now() + (err.retryAfterMs || 15000);
      item.ec = 'rate_limited';
      item.em = 'Waiting for Canva rate limit reset…';
      return;
    }
    item.s = TRANSFER_STATUS.FAILED;
    item.ec = 'canva_rate_limited';
    item.em = 'Canva rate limit exceeded after multiple retries. Try resuming shortly.';
    return;
  }

  // Transient server/network errors: bounded exponential backoff
  if (err.retryable && item.at < TRANSFER_CONFIG.MAX_RETRIES) {
    var backoff = TRANSFER_CONFIG.BASE_RETRY_BACKOFF_MS * Math.pow(2, Math.max(0, item.at - 1));
    item.s = TRANSFER_STATUS.WAITING;
    item.nr = Date.now() + backoff;
    item.ec = code;
    item.em = 'Temporary error (' + msg + '). Retrying automatically…';
    return;
  }

  // Permanent failure — do NOT retry indefinitely
  item.s = TRANSFER_STATUS.FAILED;
  item.ec = code;
  item.em = msg;
  item.nr = 0;
}

/**
 * Requests graceful cancellation of the active transfer job.
 * Note: Canva does not provide an API endpoint to cancel an already-submitted upload job,
 * so cancellation prevents any queued 'waiting' items from being submitted.
 */
function cancelTransferJob_(jobId) {
  return withScriptLock_(function () {
    var job = loadTransferJob_();
    if (!job || (jobId && job.jobId !== jobId)) {
      throw createApiError_('job_not_found', 'No active transfer job found.', 404, false);
    }
    job.cancelRequested = true;
    var processingCount = countByStatus_(job.items, TRANSFER_STATUS.PROCESSING);
    if (job.phase === 'collecting' || job.phase === 'paused' || processingCount === 0) {
      job.phase = 'cancelled';
      job.completedAt = Date.now();
      job.leaseToken = '';
      job.leaseExpiresAt = 0;
      appendTransferHistoryLocked_(buildHistoryEntry_(job));
    }
    saveTransferJob_(job);
    logSafe_('INFO', 'Transfer', 'Cancellation requested', { jobId: job.jobId, phase: job.phase });
    return serializeJobForClient_(job);
  });
}

/**
 * Re-queues failed items (excluding permanently unsupported video pins) for retry.
 */
function retryFailedTransferItems_(jobId) {
  return withScriptLock_(function () {
    var job = loadTransferJob_();
    if (!job || (jobId && job.jobId !== jobId)) {
      throw createApiError_('job_not_found', 'Transfer job not found.', 404, false);
    }

    var requeued = 0;
    for (var i = 0; i < job.items.length; i++) {
      var item = job.items[i];
      if (item.s !== TRANSFER_STATUS.FAILED) continue;
      if (item.ec === 'video_pin_unsupported' || item.ec === 'invalid_image_url' || item.ec === 'file_too_big' || item.ec === 'unsupported_format') {
        continue;
      }
      item.s = TRANSFER_STATUS.WAITING;
      item.at = 0;
      item.pa = 0;
      item.cj = '';
      item.ec = '';
      item.em = '';
      item.nr = 0;
      requeued++;
    }

    if (requeued === 0) {
      throw createApiError_('nothing_to_retry', 'No retryable failed items were found.', 400, false);
    }

    job.cancelRequested = false;
    job.phase = 'transferring';
    job.completedAt = null;
    job.lastError = '';
    job.leaseToken = '';
    job.leaseExpiresAt = 0;
    saveTransferJob_(job);

    logSafe_('INFO', 'Transfer', 'Re-queued failed items', { jobId: job.jobId, requeued: requeued });
    return serializeJobForClient_(job);
  });
}

/**
 * Clears the current active/finished transfer job panel state.
 */
function dismissTransferJob_() {
  withScriptLock_(function () {
    deleteTransferJob_();
  });
  return { cleared: true };
}

/**
 * Returns the active or most recent transfer job snapshot for UI hydration/resuming.
 */
function getActiveTransferJob_() {
  var job = loadTransferJob_();
  return job ? serializeJobForClient_(job) : null;
}

/**
 * Persists job state safely, keeping or releasing the lease token.
 */
function persistWithLease_(job, leaseToken, keepLease) {
  withScriptLock_(function () {
    var latest = loadTransferJob_();
    if (!latest || latest.jobId !== job.jobId) return;
    if (latest.cancelRequested) job.cancelRequested = true;
    job.leaseToken = keepLease ? leaseToken : '';
    job.leaseExpiresAt = keepLease ? (Date.now() + TRANSFER_CONFIG.LEASE_TTL_MS) : 0;
    saveTransferJob_(job);
  });
}

function isJobActive_(phase) {
  return phase === 'collecting' || phase === 'transferring';
}

function isItemTerminal_(item) {
  return item.s === TRANSFER_STATUS.COMPLETED ||
    item.s === TRANSFER_STATUS.FAILED ||
    item.s === TRANSFER_STATUS.SKIPPED;
}

function isAuthError_(err) {
  if (!err) return false;
  return err.status === 401 ||
    err.code === 'canva_not_connected' ||
    err.code === 'canva_token_expired' ||
    err.code === 'canva_auth_revoked' ||
    err.code === 'pinterest_not_connected' ||
    err.code === 'pinterest_token_expired' ||
    err.code === 'pinterest_auth_revoked';
}

function countByStatus_(items, status) {
  var count = 0;
  for (var i = 0; i < items.length; i++) {
    if (items[i].s === status) count++;
  }
  return count;
}

function computeJobSummary_(job) {
  var items = Array.isArray(job.items) ? job.items : [];
  var summary = {
    total: items.length,
    waiting: 0,
    uploading: 0,
    processing: 0,
    completed: 0,
    failed: 0,
    skipped: 0,
    retryableFailed: 0
  };
  for (var i = 0; i < items.length; i++) {
    var s = items[i].s;
    if (summary.hasOwnProperty(s)) {
      summary[s]++;
    }
    if (s === TRANSFER_STATUS.FAILED) {
      var ec = items[i].ec;
      if (ec !== 'video_pin_unsupported' && ec !== 'invalid_image_url' && ec !== 'file_too_big' && ec !== 'unsupported_format') {
        summary.retryableFailed++;
      }
    }
  }
  var settled = summary.completed + summary.failed + summary.skipped;
  summary.percent = summary.total > 0 ? Math.round((settled / summary.total) * 100) : 0;
  return summary;
}

function buildHistoryEntry_(job) {
  var sum = computeJobSummary_(job);
  return {
    jobId: job.jobId,
    mode: job.mode,
    boardId: job.boardId,
    boardName: job.boardName,
    phase: job.phase,
    total: sum.total,
    completed: sum.completed,
    failed: sum.failed,
    skipped: sum.skipped,
    createdAt: job.createdAt,
    completedAt: job.completedAt || Date.now()
  };
}

/**
 * Produces a clean, UI-friendly, secret-free transfer job snapshot.
 */
function serializeJobForClient_(job) {
  var summary = computeJobSummary_(job);
  var items = (job.items || []).map(function (it) {
    return {
      id: it.id,
      boardId: it.b,
      title: it.t,
      previewUrl: it.p,
      status: it.s,
      uploadMethod: it.m,
      isDuplicate: Boolean(it.d),
      assetId: it.ai || '',
      errorCode: it.ec || '',
      errorMessage: it.em || ''
    };
  });

  return {
    jobId: job.jobId,
    mode: job.mode,
    boardId: job.boardId,
    boardName: job.boardName,
    phase: job.phase,
    pagesCollected: job.pagesCollected || 0,
    cancelRequested: Boolean(job.cancelRequested),
    truncatedByLimit: Boolean(job.truncatedByLimit),
    skipDuplicates: Boolean(job.skipDuplicates),
    lastError: job.lastError || '',
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    completedAt: job.completedAt || null,
    summary: summary,
    items: items
  };
}

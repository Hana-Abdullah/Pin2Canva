# Pin2Canva

> **Tablet Setup Studio:** Open [https://hana-abdullah.github.io/Pin2Canva/](https://hana-abdullah.github.io/Pin2Canva/) to copy or download all 9 files with one tap.
>
> **Important:** GitHub Pages hosts the public setup/installer site only (zero secrets or personal data). Pinterest API v5 and Canva Connect API require server-side OAuth 2.0 token exchange, so the actual transfer web app runs privately inside your own **Google Apps Script** deployment.

A private, single-user **Pinterest-to-Canva** transfer web application built entirely on **Google Apps Script** (HTML5, CSS3, Vanilla JavaScript), **Pinterest API v5**, and the **Canva Connect API** with OAuth 2.0 (including PKCE S256 for Canva).

Connect your personal Pinterest and Canva accounts once, browse your boards, select pins across paginated pages (or transfer an entire board), and send images straight into your Canva Uploads library without manually downloading a single file.

---

## Project Files

Upload these files into your Google Apps Script project:

| File | Purpose |
| --- | --- |
| `appsscript.json` | Manifest (`V8` runtime, `Execute as: USER_DEPLOYING`, `Access: MYSELF`, minimal scopes). |
| `Code.gs` | Web App entry point (`doGet`), single-use OAuth callback router, owner access check, and secret-free RPC endpoints. |
| `Storage.gs` | `PropertiesService` wrapper, `LockService` concurrency guard, single-use OAuth CSRF state & PKCE helpers, chunked duplicate registry, chunked transfer queue, and secret-redacting logger. |
| `Pinterest.gs` | Pinterest API v5 OAuth 2.0, continuous refresh tokens, board & pin pagination, best image variant selection, and graceful disconnect. |
| `Canva.gs` | Canva Connect API OAuth 2.0 + PKCE (`S256`), atomic single-use refresh token rotation, `/users/me` identity lookup, URL-based asset upload (`POST /rest/v1/url-asset-uploads`), binary fallback (`POST /rest/v1/asset-uploads`), and job polling. |
| `Transfer.gs` | Resumable, batched transfer state machine (Mode A: Entire Board, Mode B: Selected Pins), duplicate prevention, rate-limit pacing, bounded retries, cancel, and resume. |
| `Index.html` | Application HTML5 structure with `HtmlService` template includes and GAS-sandbox-safe OAuth modal. |
| `Styles.html` | Pinterest-inspired warm off-white, white card, charcoal, and muted crimson CSS design system with responsive masonry gallery. |
| `JavaScript.html` | Vanilla JS frontend state machine, XSS-safe rendering, cross-page selection `Map`, and live resumable transfer runner. |

*(Optional local dev file, do **not** paste into Apps Script: `tests/run_tests.js` — local Node.js verification suite.)*

---

## Verified API Specifications

All integrations match the official Pinterest API v5 and Canva Connect API documentation:

### Pinterest API v5
- **Authorization URL:** `https://www.pinterest.com/oauth/`
- **Token URL:** `https://api.pinterest.com/v5/oauth/token` (or `api-sandbox.pinterest.com` if `PINTEREST_ENV=sandbox`)
- **Revoke URL:** `https://api.pinterest.com/v5/oauth/token/revoke` (note: remote revocation requires 2FA on the Pinterest app owner account; Pin2Canva handles error `1201` gracefully and always clears local tokens)
- **Boards:** `GET /v5/boards`
- **Board Pins:** `GET /v5/boards/{board_id}/pins`
- **Minimum Scopes Requested:** `boards:read,pins:read`
- **Connection Verification:** Uses `GET /v5/boards?page_size=1` so `user_accounts:read` is **not** required.

### Canva Connect API
- **Authorization URL:** `https://www.canva.com/api/oauth/authorize` (PKCE `code_challenge_method=s256`)
- **Token URL:** `https://api.canva.com/rest/v1/oauth/token` (HTTP Basic auth + `code_verifier`)
- **Revoke URL:** `https://api.canva.com/rest/v1/oauth/revoke`
- **User Identity:** `GET https://api.canva.com/rest/v1/users/me` (cached for duplicate prevention key `pinId + user_id + team_id`; rate limit: 10 req/min)
- **Optional Profile Name:** `GET https://api.canva.com/rest/v1/users/me/profile` (only called when `CANVA_INCLUDE_PROFILE=true`)
- **Primary Upload (URL):** `POST https://api.canva.com/rest/v1/url-asset-uploads` (30 req/min, JSON `{ name, url }`)
- **Poll URL Upload:** `GET https://api.canva.com/rest/v1/url-asset-uploads/{jobId}` (180 req/min, requires `asset:read`)
- **Fallback Upload (Binary):** `POST https://api.canva.com/rest/v1/asset-uploads` (`application/octet-stream` + `Asset-Upload-Metadata: { "name_base64": "..." }`, unencoded name max **50 chars**)
- **Poll Binary Upload:** `GET https://api.canva.com/rest/v1/asset-uploads/{jobId}` (180 req/min, requires `asset:read`)
- **Minimum Scopes Requested:** `asset:read asset:write` (`asset:write` alone does **not** grant `asset:read`, which is required to verify async job completion)

---

## Step-by-Step Setup & Deployment

### Step 1: Create the Google Apps Script Project
1. Go to [script.google.com](https://script.google.com) and click **New project**.
2. Name it **Pin2Canva**.
3. Open **Project Settings** and check **Show "appsscript.json" manifest file in editor**.
4. Replace `appsscript.json` with the contents of `appsscript.json`.
5. Create each script file (using `+` → **Script**) and paste its code:
   - `Code.gs` (replace default contents)
   - `Storage.gs`
   - `Pinterest.gs`
   - `Canva.gs`
   - `Transfer.gs`
6. Create each HTML file (using `+` → **HTML**) and paste its code:
   - `Index.html`
   - `Styles.html`
   - `JavaScript.html`

### Step 2: Deploy as a Private Web App (to get your Redirect URI)
1. Click **Deploy** → **New deployment**.
2. Click the gear icon next to *Select type* and choose **Web app**.
3. Configure:
   - **Description:** `Pin2Canva v1`
   - **Execute as:** **Me**
   - **Who has access:** **Only myself**
4. Click **Deploy** and authorize the requested Google permissions (`script.external_request` and `userinfo.email`).
5. Copy the resulting **Web app URL** — it ends in `/exec`:
   ```text
   https://script.google.com/macros/s/<YOUR_DEPLOYMENT_ID>/exec
   ```
   > **Important:** Pin2Canva uses server-side CSRF `state` mapping to tell Pinterest and Canva callbacks apart, so you register this **exact clean `/exec` URL** (no extra query parameters needed!) in both developer portals.

### Step 3: Register Your Pinterest App
1. Go to the [Pinterest Developer Portal](https://developers.pinterest.com/apps/) and create an app.
2. In your app settings, note your **App ID** and **App Secret Key**.
3. Under **Redirect URIs**, add your exact Google Apps Script Web App `/exec` URL and save.
4. Note your access tier:
   - If your app only has **Trial / Sandbox** access, set `PINTEREST_ENV` = `sandbox` in Script Properties to talk to `https://api-sandbox.pinterest.com/v5`.
   - For real personal boards, use **Production** (`PINTEREST_ENV` = `production`, the default) with Standard access.

### Step 4: Register Your Canva Connect App
1. Go to the [Canva Developer Portal](https://www.canva.com/developers/) → **Your apps** → **Create an app** (choose a **public or private** app using OAuth Authorization Code + PKCE — do *not* choose a Service app).
2. Under **Outside Canva** → **Configuration**, enable your integration, copy your **Client ID**, and generate & save your **Client Secret** (starts with `cnvca`).
3. Under **Scopes**, enable:
   - `asset:read` (required to poll upload job status)
   - `asset:write` (required to upload images)
   - *(Optional)* `profile:read` if you want your Canva display name shown in the dashboard
4. Under **Redirect URLs**, add your exact Google Apps Script Web App `/exec` URL and save.

### Step 5: Enter API Credentials in Script Properties
In the Apps Script Editor, go to **Project Settings** → **Script Properties** → **Add script property** and add:

| Property Name | Required | Value |
| --- | --- | --- |
| `PINTEREST_CLIENT_ID` | Yes | Your Pinterest App ID |
| `PINTEREST_CLIENT_SECRET` | Yes | Your Pinterest App Secret Key |
| `CANVA_CLIENT_ID` | Yes | Your Canva Client ID |
| `CANVA_CLIENT_SECRET` | Yes | Your Canva Client Secret (`cnvca...`) |
| `WEB_APP_URL` | Recommended | Your exact `/exec` Web App URL (ensures OAuth redirect URI matches even during test deployments) |
| `OWNER_EMAIL` | Optional | Your Google account email as an extra allowlist check |
| `PINTEREST_ENV` | Optional | `production` (default) or `sandbox` |
| `CANVA_INCLUDE_PROFILE` | Optional | `true` to also request `profile:read` (default: disabled for minimal scopes) |

> **Security:** Never paste credentials into `.gs` or `.html` source files. Script Properties stay strictly server-side and are never returned to the browser or written to logs.

### Step 6: Run Configuration Check & Open Pin2Canva
1. In the Apps Script Editor, select `checkConfiguration` in the function dropdown and click **Run** to inspect a secret-free status summary in the Execution Log.
2. Open your deployed `/exec` Web App URL.
3. Click **Connect Pinterest** → **Continue to Pinterest** → approve access.
4. Click **Connect Canva** → **Continue to Canva** → approve access.
5. Browse your boards, select images (or click **Transfer Entire Board**), and watch confirmed uploads appear in your Canva **Uploads** library!

> **Note on Google Apps Script updates:** Whenever you edit code in Apps Script, create a new deployment version (**Deploy** → **Manage deployments** → pencil icon → **Version: New version** → **Deploy**) so the `/exec` URL serves your updated code while keeping the exact same Redirect URI.

---

## Key Technical Safeguards & Platform Limits

- **Canva Single-Use Refresh Tokens:** Every Canva refresh rotates the refresh token and invalidates the old one. `Canva.gs` wraps token refreshes in `LockService.getScriptLock()` with double-checked locking and atomic writes so concurrent calls never revoke your connection.
- **Google Apps Script 6-Minute Execution Limit:** Large transfers run as resumable ~20-second batches orchestrated by `Transfer.gs`. Progress persists in Script Properties so you can reload the tab and click **Resume Transfer** if interrupted.
- **Script Properties Size Limits (9 KB / value, 500 KB total):** Both the duplicate-transfer registry and the active transfer queue automatically shard across multiple `< 7.2 KB` properties and clean up orphaned shards when shrinking. A safety ceiling of `400` pins per job prevents exhausting the 500 KB store.
- **URL Upload + Server-Side Fallback:** Primary uploads use `POST /rest/v1/url-asset-uploads`. If Canva returns `fetch_failed` (for instance, if a CDN rejects Canva's fetcher), `Transfer.gs` automatically performs a single server-side fetch, validates the MIME type and size (images `< 25 MB` fallback cap, SVGs `< 3 MB`), and uploads raw bytes via `POST /rest/v1/asset-uploads` with UTF-8-safe Base64 metadata (`name_base64`, max 50 chars).
- **Rate Limits:** Enforces `>= 2.1s` spacing between Canva POST upload requests (30 req/min limit) and honors HTTP `429` `Retry-After` headers with bounded retries (max 3 attempts).
- **Cancellation Honesty:** Canva does not provide an endpoint to cancel an already-submitted asset upload job. Clicking **Cancel Transfer** immediately stops queuing/submitting new items and lets any already-submitted in-flight jobs report their true final status.
- **Video Pins:** Pinterest video pins (`media_type: "video"`) are clearly flagged and skipped during image transfer.

---

## Testing & Verification Status

Because no live Pinterest or Canva API credentials are present in this environment, tests are split honestly into **locally verified** and **awaiting your credentials**:

### Verified Locally (`node tests/run_tests.js` — 19/19 Passed)
- Shared GAS V8 global scope load across all 5 `.gs` files
- `appsscript.json` manifest validity and `MYSELF` restriction
- `JavaScript.html` syntax check, all DOM ID cross-references against `Index.html`, all `callServer()` RPC names against `Code.gs`
- Secret redaction logger (masks tokens, secrets, auth codes, `Authorization` headers)
- RFC 7636 PKCE `code_verifier` / `code_challenge` (`S256`) matching Node `crypto`
- OAuth CSRF state single-use enforcement and replay rejection
- Sharded duplicate registry chunking (`> 9 KB`, 250 entries) & orphaned shard cleanup
- `doGet` owner email restriction
- UTF-8-safe emoji truncation (`<= 50` chars) for Canva `Asset-Upload-Metadata`
- Pinterest OAuth exchange, boards/pins pagination, best image variant selection (`1200x` over `600x`/`150x150`, video pin detection), no token leakage in `getBootstrapState()`
- Canva single-use refresh token rotation under lock
- Mode B (`selected_pins`): async polling (`in_progress` -> `success`), `fetch_failed` -> binary fallback, permanent `file_too_big` failure, duplicate skip, and failed pins **not** marked as duplicates
- Mode A (`entire_board`): multi-page pin collection + upload completion, plus mid-collection cancellation
- All-duplicate job completion without nested `LockService` deadlock
- Explicit duplicate re-transfer override (`skipDuplicates: false`)
- HTTP `429` `Retry-After` backoff and `retryFailedTransferItems` skipping permanently unsupported pins

### Awaiting Your Live Credentials & Deployment
Run these end-to-end checks once you deploy and enter your Pinterest & Canva credentials:
1. Connect Pinterest successfully via live OAuth.
2. Retrieve all accessible boards (including multiple pages if > 25 boards).
3. Open a board and verify masonry gallery previews and real pin metadata.
4. Load additional pages of pins and verify cross-page selection preservation.
5. Transfer selected pins and confirm assets appear in Canva **Uploads**.
6. Transfer an entire board and verify summary counts match Canva **Uploads**.
7. Re-run the same board with **Skip duplicates** enabled and confirm previously uploaded pins are skipped; then toggle off to confirm re-upload works.
8. Verify live handling of unavailable images, revoked/expired tokens, and interrupted-transfer resume by refreshing the tab mid-transfer.

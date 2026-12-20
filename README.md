# CyberAware

CyberAware is a Flask-backed cybersecurity awareness dashboard. URL phishing screening combines a raw-URL-only model trained from UCI PhiUSIIL with separate rule checks, and digital-arrest message screening uses an XGBoost baseline. Both model-based detectors require separately supplied, authorized model artifacts; the active artifacts are not included in this public repository. If a required artifact is missing, the corresponding detection endpoint may return HTTP 503. Optional external URL reputation checks can query Google Safe Browsing, VirusTotal, and URLScan.io from Flask. Android application permissions use an explainable rule-based exposure score; this is not a malware verdict. The phishing model is not a guarantee of threat detection, and the digital-arrest and permission examples remain synthetic educational data.

## Project structure

| Path | Purpose |
| --- | --- |
| `app.py`, `wsgi.py` | Flask application factory, local entry point, and production WSGI entry point |
| `backend/api.py`, `backend/dashboard_api.py`, `backend/learning_api.py` | Detection, dashboard, and awareness REST routes |
| `backend/services/url_detection.py` | Shared URL validation, feature extraction, model prediction, rule checks, and risk assessment |
| `backend/services/phishing.py`, `backend/services/url_features.py` | Direct/message/QR input adapters and shared URL feature schema |
| `backend/services/` | Message, QR-image, permission, and external-reputation analysis |
| `backend/models/` | Local runtime directory for separately supplied, authorized model artifacts; active artifacts are excluded from Git |
| `backend/model_registry.py` | Stable model IDs, artifact paths, version IDs, and report persistence |
| `backend/database.py` | SQLite/PostgreSQL connections and shared data-access functions |
| `migrations/`, `alembic.ini` | Versioned schema migrations; apply explicitly before production workers start |
| `templates/`, `static/` | HTML templates (including the public government-help directory), CSS, and browser JavaScript |
| `ml/train_*.py`, `ml/data/`, `ml/reports/` | Local training scripts, UCI dataset setup guidance, isolated synthetic examples, and locally generated reports; `ml/reports/` is Git-ignored and absent from a fresh checkout |
| `tests/` | Python unit and Flask integration tests |
| `instance/` | Local SQLite database; ignored by Git and not part of a source deployment |

Keep the existing modular layout. `.gitignore` excludes downloaded datasets, candidate artifacts, generated reports, and the active model files from source control. The active model files remain excluded because their redistribution rights have not yet been verified; do not commit or publicly distribute them. The checked-in synthetic CSVs are test/educational fixtures, not production training data. The PhiUSIIL URL test metrics are evidence only for the documented domain-separated split, not a guarantee of future detection.

## Scalability and extension points

The current application remains a modular Flask monolith; splitting it into services is not needed at this stage:

```text
templates/ + static/ → Flask blueprints/API → backend/services/ → backend/database.py → SQLite or PostgreSQL
                                  ↑
                           ml/train_*.py → local model reports + runtime artifacts
```

- **Frontend and API:** HTML/CSS/JavaScript remain independent of inference internals. Detection and awareness routes already return JSON, which is a useful future mobile API boundary. Native mobile authentication should be added when a native client exists; the current web app uses Flask session cookies.
- **Detection modules:** direct URLs and decoded QR URLs continue through the shared URL service. Add a scam category as a focused service and API adapter, then update the category metadata, scan-history constraints, and tests. QR-image classification remains optional and separate from decoded-URL analysis.
- **Threat intelligence:** provider calls are isolated in `backend/services/external_reputation.py` and are opt-in. Add providers behind that boundary, preserving per-provider status, timeouts, data-minimization, and user consent; never put API keys in the frontend.
- **Model artifacts:** `backend/model_registry.py` defines stable model IDs and artifact filenames. Runtime and training use `CYBERAWARE_MODEL_DIR` (default `backend/models`), so the frontend does not depend on filenames or model choices. The active phishing and Digital Arrest model files are excluded from this public repository pending verification of redistribution rights. Model-based inference requires separately supplied, authorized artifacts; do not commit or publicly distribute these files. If a required artifact is missing, `/api/detect/phishing` or `/api/detect/digital-arrest` may return HTTP 503. Training outputs include model version, dataset SHA-256, pipeline version, independent-test metrics, and dataset attribution where supplied. Reports are generated locally under the Git-ignored `ml/reports/` directory and are not included in a fresh checkout. Older model weights are not yet retained for rollback; add candidate-artifact promotion and rollback before operating production retraining.
- **Persistence:** `backend/database.py` is the shared repository boundary for SQLite and PostgreSQL. SQLite remains the local development default; `CYBERAWARE_DATABASE_URL` selects PostgreSQL when configured. PostgreSQL connections use SQLAlchemy pooling, required TLS, short connection timeouts, and generic failure messages. Schema changes are versioned with Alembic and are never run automatically by production workers.
- **Training and data:** training stays outside Flask request handling. Add datasets through the existing raw-URL or QR-manifest loaders, record source/licence information, and keep source/domain/time-separated evaluation. Do not train on user-submitted scan history.

Before production, provision the database, apply the Alembic migration once as a deployment/release step, and test the deployed configuration. Existing SQLite records are not automatically copied into PostgreSQL; plan and validate any required data transfer separately. Before a native mobile release, add suitable token authentication, rate limiting, and mobile-specific privacy review.

## Windows development

Use Python 3.12. From PowerShell in the project directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Edit `.env` only on your machine, then start the development server:

```powershell
.\.venv\Scripts\python.exe -m flask --app app run --debug
```

Open <http://127.0.0.1:5000/>. A fresh checkout does not include the active phishing or Digital Arrest model artifacts. To use model-based phishing or Digital Arrest detection, obtain and supply authorized artifacts separately in `CYBERAWARE_MODEL_DIR` (default `backend/models`); do not commit or publicly distribute them. Without a required artifact, the corresponding detection endpoint may return HTTP 503. The repository is therefore not fully ready for deployment with all model-based detection enabled until those artifacts are supplied. The phishing trainer requires an explicit raw-URL dataset; for example, use `python ml\train_phishing_model.py --dataset path\to\urls.csv --dataset-citation "source" --dataset-license "verified terms"`. The optional QR image trainer requires an audited manifest and verified citation/licence. Training records a model version and generates a local metrics report; review the data provenance and limitations before using an artifact. Run tests with:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

### Environment variables and credentials

`app.py` reads `.env` for local development and reads ordinary process environment variables in production. `.env` is ignored by Git; `.env.example` contains names and safe defaults only.

| Variable | Purpose | Default |
| --- | --- | --- |
| `APP_ENV` | Environment label; use `production` on the host | `development` |
| `FLASK_DEBUG` | Enables the built-in debugger only for local development | `false` |
| `LOG_LEVEL` | Application log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) | `INFO` |
| `CYBERAWARE_DATABASE` | SQLite file path used when no PostgreSQL URL is set | `instance/cyberaware.sqlite3` |
| `CYBERAWARE_DATABASE_URL` | PostgreSQL connection URL; when set, PostgreSQL is selected and SQLite is never used as a fallback | unset |
| `CYBERAWARE_MAX_CONTENT_LENGTH` | Maximum HTTP request size in bytes | `6291456` (6 MiB) |
| `CYBERAWARE_MODEL_DIR` | Directory for separately supplied, authorized runtime model artifacts and training outputs | `backend/models` |
| `APP_SECRET_KEY` | Secret used to sign Flask session cookies; required in production | unset |
| `CYBERAWARE_RATE_LIMIT_STORAGE_URL` | Shared Redis storage URI for rate-limit counters; required in production and should be stored as a host secret | `memory://` in development only |
| `CYBERAWARE_RATE_LIMIT_KEY_PREFIX` | Namespace for rate-limit keys when sharing Redis | `cyberaware` |
| `CYBERAWARE_TRUSTED_PROXY_HOPS` | Number of trusted reverse-proxy hops used to derive the client IP; configure only when the proxy sanitizes forwarded headers | `0` |
| `CYBERAWARE_LOGIN_LIMIT_PER_15_MINUTES` | Login POST requests per client IP per 15 minutes | `10` |
| `CYBERAWARE_REGISTER_LIMIT_PER_HOUR` | Registration POST requests per client IP per hour | `5` |
| `CYBERAWARE_PHISHING_LIMIT_PER_MINUTE` | Phishing detection requests per client IP per minute | `30` |
| `CYBERAWARE_DIGITAL_ARREST_LIMIT_PER_MINUTE` | Digital Arrest detection requests per client IP per minute | `10` |
| `CYBERAWARE_APK_LIMIT_PER_MINUTE` | APK/permission analysis requests per client IP per minute | `5` |
| `CYBERAWARE_QR_LIMIT_PER_MINUTE` | QR analysis requests per client IP per minute, shared across QR routes and QR-image submissions on the phishing route | `10` |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional server-side Google key | unset |
| `VIRUSTOTAL_API_KEY` | Optional server-side VirusTotal key | unset |
| `URLSCAN_API_KEY` | Optional server-side URLScan key | unset |

Set only the provider keys you intend to use. For local PowerShell sessions, for example:

```powershell
$env:VIRUSTOTAL_API_KEY = "your-key"
```

For production, set keys in the host's secret/environment-variable manager. Never put credentials in HTML, JavaScript, source control, or this README. No API key is required to run the local detectors. If a key is absent, its provider reports `not_configured`; external checks are opt-in and are not made by default. Google Safe Browsing v4 is restricted to non-commercial use; commercial use should evaluate [Google Web Risk](https://cloud.google.com/web-risk) instead.

CyberAware uses Flask signed-cookie sessions for authentication. Set `APP_SECRET_KEY` to a long random value through the host secret manager. Development creates a temporary random key only for the process; `APP_ENV=production` refuses to start without `APP_SECRET_KEY`. Session cookies are HTTP-only and use SameSite=Lax; production cookies also use Secure.

The phishing detector analyzes URL text only. It never requests, visits, or opens analyzed destinations. Direct URLs and HTTP(S) URLs decoded from uploaded QR images or the browser camera both call `backend.services.url_detection.detect_url`: the same normalization, feature extraction, model artifact, rules, and risk calculation. `backend.services.phishing` handles input-specific validation and orchestration; uploaded PNG, JPG/JPEG, or WebP QR images are size/dimension checked and decoded in memory. Camera scanning uses browser support and permission, then sends decoded text to the same QR-content analysis route. QR images are not saved, and camera scanning does not upload an image. Non-URL QR payloads are classified as content and do not enter URL prediction. Messages are only scanned for embedded HTTP(S) URLs; message-language classification is not implemented. Future URL input methods should adapt into the shared engine rather than add another URL predictor.

When the external-check option is selected, the backend sends only the **origin** (scheme, public hostname, and non-default port) from the directly entered Website URL field. It omits paths, query parameters, fragments, message text, URLs extracted from messages, and QR destinations; private/local hosts are skipped. The origin is disclosed to the selected providers, so do not enable this for private or confidential links. VirusTotal documents that API-queried indicators may be added to its dataset; its integration uses the existing URL-report `GET` only, never URL submission. URLScan uses its existing-search API, never its scan-submission API (which actively browses submitted URLs). Google Safe Browsing matches are described as potential risks and display the required Google advisory attribution. The combined risk can be elevated by a provider match, but a clean/no-match response never lowers local risk or guarantees safety. Provider timeouts, rate limits, key errors, missing reports, and skipped checks are returned per source rather than treated as clean.

Official API references: [Google Safe Browsing Lookup API](https://developers.google.com/safe-browsing/v4/lookup-api) and [usage restrictions/quotas](https://developers.google.com/safe-browsing/v4/usage-limits); [VirusTotal URL report](https://docs.virustotal.com/reference/url-info) and its [URL submission/data-sharing notice](https://docs.virustotal.com/reference/scan-url); [URLScan Search API](https://urlscan.io/docs/search/) and [API introduction](https://docs.urlscan.io/pages/api-intro).

## URL phishing model and evaluation

The primary URL model is trained from the official [UCI PhiUSIIL Phishing URL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), licensed CC BY 4.0. Training maps the source labels (`0` phishing, `1` legitimate) into CyberAware's internal labels (`1` phishing, `0` legitimate) and uses only raw `URL` text and `label`. URL character n-grams and structural features are extracted without visiting the destination; all webpage-derived dataset columns are ignored. Direct URL input and decoded QR URLs continue to use the same runtime pipeline.

The training script compares Logistic Regression, Random Forest and XGBoost, selects on validation data, and reports independent-test accuracy, precision, recall, F1-score and confusion matrix for each model. Splits are grouped by registrable domain to reduce URL/domain leakage. PhiUSIIL has no per-URL timestamps, so the results do not prove future-in-time detection. The synthetic URL fixture at `tests/fixtures/phishing_urls_synthetic.csv` is not the production training source. See [ml/data/README.md](./ml/data/README.md) for UCI attribution, setup, safe candidate training, testing and promotion instructions. Training generates metrics reports locally under `ml/reports/`; that Git-ignored directory and its reports are not included in the public repository or a fresh checkout.

## Government cybersecurity help

The public `/government-help` page is available without a CyberAware account. It links directly to the National Cyber Crime Reporting Portal, I4C, CERT-In, Sanchar Saathi, and Chakshu; `tel:1930` is available on supported mobile devices. Resource names and descriptions were checked against the linked official government pages on 12 December 2026.

If financial cyber fraud has occurred, contact 1930 promptly and submit a report through [cybercrime.gov.in](https://cybercrime.gov.in/). Sanchar Saathi describes Chakshu as a facility for suspected fraudulent communications, including calls, SMS, and WhatsApp; it directs people who have already lost money to 1930 or the cybercrime portal instead. I4C describes its cybercrime coordination role; CERT-In publishes cybersecurity alerts and advisories.

CyberAware is an independent awareness and detection platform, not a government authority or reporting channel. The help page does not submit reports on a user's behalf.

The phishing candidate trainer requires an explicit dataset path and defaults to the PhiUSIIL label profile. It writes candidate model artifacts and reports separately from the active model; review actual independent-test results before promotion. The synthetic URL CSV is not used by the app's production prediction path. Any new dataset still needs source, license, schema and label verification before retraining.

The digital-arrest module normalizes message text, applies TF-IDF word/unigram-bigram features, and trains an XGBoost classifier. The model output is an uncalibrated pattern score and is displayed with that limitation; the 0.5 decision threshold controls the existing prediction label. Independent rule checks use seven weighted categories: authority impersonation and arrest/legal threats (2 points each), urgent payment demands and secrecy/isolation (2 points each), legal-case claims (1 point), credential/code requests (2 points), and remote-access requests (2 points). A contextual clause layer filters these regex matches so direct demands can be distinguished more clearly from negated warnings, educational quotations, police/court news and ordinary payment reminders. The contextual layer does not change the original regex definitions, weights, model threshold or API fields; it is kept alongside a legacy rule implementation for comparison and rollback. A separate direct-demand clause can preserve scam indicators even when another clause contains an educational warning.

`ml/data/digital_arrest_messages.csv` contains 82 fictional English examples authored for the project: 40 scam-pattern and 42 ordinary/educational examples. It is a synthetic dataset, not a real collection of incidents or representative scam messages. `ml/data/digital_arrest_README.md` documents these limitations. When run, `ml/train_digital_arrest_model.py` saves a model artifact to `CYBERAWARE_MODEL_DIR` and generates a local report under `ml/reports/` with accuracy, precision, recall, F1-score, and confusion matrix. The active model files are excluded from Git, and the report directory is Git-ignored; do not assume either is present in a fresh checkout. The report's `independent_test_results` name refers only to the documented synthetic random-row split in that report; it does not mean independent real-world validation. The random row-split metrics are workflow checks only. Rule hits and model outputs can produce false positives or miss scams; they cannot verify the sender, prove intent, or establish that a crime occurred. Submitted message text is not persisted; only the scan category, risk band, and timestamp are recorded.

Recent focused verification ran 21 relevant software tests: 8 Digital Arrest unit tests, 6 Digital Arrest API tests, 1 dashboard/privacy test, 5 authentication tests, and 1 missing-CSRF test. These passed, 0 failed. This evidence verifies implementation, API compatibility, temporary-database privacy and contextual rule behavior; it is not evidence of real-world model accuracy or a false-positive/false-negative rate.

The Android permission module scores declared permission identifiers and recognized combinations. Individual permissions contribute small exposure points; combinations (for example SMS plus contacts, accessibility plus overlays, or background location plus sensors) add explainable points. Bands are low (0–24), medium (25–49), and high (50–100). A single sensitive permission never establishes malicious behaviour, and a low score does not prove safety. `ml/data/android_permission_profiles.csv` contains 30 synthetic, labeled permission-exposure scenarios; `ml/data/android_permission_profiles_README.md` explains why they are not used to train XGBoost. Their labels are illustrative, rule-aligned scenarios—not verified malware labels—so a classifier trained on them would give misleading evidence of accuracy. The current detector reports rule-based findings only.

The application-permission endpoint accepts JSON permission identifiers and also supports multipart APK uploads. APK files are limited to 5 MiB and are inspected as a static ZIP/manifest analysis only. The server validates the archive and Android manifest, reports package metadata, declared permissions, archive inventory and selected static indicators, but does not install or execute APK code and does not determine that an app is malware. Static findings are not a dynamic or complete malware verdict.

## Live dashboard and SQLite data

The dashboard loads its values from `/api/dashboard`; it does not seed or display demo scan counts. An empty database produces zero counts and empty recent-history lists. Detection history is filtered by the authenticated account and includes URL/QR-specific totals, a short result summary, and links to individual redacted reports. Scan reports retain prediction/risk, rule indicators, and safety recommendations, but not raw URLs, message text, decoded QR text, application names, permission selections, or uploaded images. The `/api/dashboard/scans/<id>` endpoint checks ownership in its database query and returns 404 for another user's or nonexistent report.

The SQLite schema is initialized automatically in `instance/cyberaware.sqlite3` for local development. Set `CYBERAWARE_DATABASE` to select another SQLite file. The local schema initializer safely adds the supported columns to older SQLite databases; run it explicitly with `flask --app app init-db` when needed.

| Table | Stored data |
| --- | --- |
| `users` | Account name, email, password hash, preferred learning language, and account timestamps |
| `scan_history` | Authenticated user, scan category/type, risk level/group, timestamp, and redacted report JSON |
| `quiz_attempts` | Browser UUID, category, score, total, percentage, and timestamp; no selected answers |
| `learning_progress` | Browser UUID, article completion, attempt count, best/latest score, and update time |

`backend/database.py` contains the shared SQLite/PostgreSQL connection and query functions. The dashboard returns overall scan totals, low-risk/suspicious/high-risk/unclassified counts, per-category breakdowns, and the 10 most recent metadata-only scans. Quiz scores and learning progress are filtered to the browser UUID already used by the learning module. A low-risk result is not a safety guarantee. Database failures are logged without SQL statements, credentials, or request contents and return a structured HTTP 503 response; failed scan logging is not reported as a successful scan.

### PostgreSQL and Neon

Install the requirements from `requirements.txt`, then set `CYBERAWARE_DATABASE_URL` in the deployment platform's secret manager. Use the provider's PostgreSQL connection URL, including its host, database, username, and password; TLS is required by the application. Do not put the URL in source control or logs. When this variable is set, the app always selects PostgreSQL and will return an unavailable-database response rather than trying SQLite if the connection fails. Leave `CYBERAWARE_DATABASE` unset in a PostgreSQL deployment.

Run the schema migration once, as a release/deployment step, before starting web workers:

```powershell
alembic -c alembic.ini upgrade head
```

`alembic.ini` contains no credentials. Alembic reads `CYBERAWARE_DATABASE_URL` from the process environment and does not print the password. Production workers do not create or migrate database tables at startup. The initial migration creates the account, scan-history, learning-progress, and quiz-attempt tables and indexes. PostgreSQL case-insensitive email uniqueness is enforced by a unique index on the normalized email.

For local development, leave `CYBERAWARE_DATABASE_URL` unset and use the SQLite default or set `CYBERAWARE_DATABASE` to another path. The default local file is initialized automatically. Existing SQLite data is not copied to PostgreSQL by the schema migration; if existing accounts or history must be retained, perform a separately planned, backed-up data transfer and verify ownership/IDs before switching over.

PostgreSQL and local SQLite settings are mutually selected as follows:

```text
Local development: CYBERAWARE_DATABASE=instance/cyberaware.sqlite3
PostgreSQL host:   CYBERAWARE_DATABASE_URL=<provider PostgreSQL URL with TLS>
```

### SQLite backup and restore

Create a one-time backup by supplying the database source and a new destination path:

```powershell
python scripts\backup_sqlite.py backup instance\cyberaware.sqlite3 D:\CyberAwareBackups\cyberaware-20261215.sqlite3
```

The destination directory must already exist, and the destination file must not. The utility opens the source read-only, uses SQLite's online `Connection.backup()` API, then checks `PRAGMA integrity_check` and the required CyberAware tables and columns before publishing the backup. It never replaces an existing destination; choose a new filename for each backup. The final file is published atomically on filesystems that support same-directory hard links. If publication fails, the utility fails closed and removes its temporary file where possible. It prints only the destination path and status, never database records.

To restore, stop every application process and other database writer, then restore to a new path:

```powershell
python scripts\backup_sqlite.py restore D:\CyberAwareBackups\cyberaware-20261215.sqlite3 D:\CyberAwareBackups\cyberaware-restored.sqlite3
```

The restore destination must also be new. Validate the restored file before switching `CYBERAWARE_DATABASE` to it and restarting the app; retain the prior database separately until recovery is confirmed. Do not copy only the main database file while the app is running. The online backup API includes a consistent snapshot if the source is using WAL, so do not manually copy or delete `-wal` or `-shm` sidecars. This utility does not enable or change the source journal mode and does not schedule backups. Store backups outside the repository on access-controlled, encrypted persistent storage, with a defined retention and restore-test policy; backups contain sensitive account data.

## Awareness articles and quizzes

The awareness area includes practical lessons and short quizzes for phishing, digital-arrest scams, and Android application permissions. English, Hindi, Kannada, Tamil, and Telugu are supported. Lesson content, questions, answer choices, explanations, quiz feedback, and result labels use the selected language; scoring and correct option positions are unchanged. The selected language is stored on the signed-in user's account. Quiz answer keys remain on the Flask server; the API returns correct answers and explanations only after submission.

The browser creates a random UUID and stores it in `localStorage` to associate lesson and score progress with that browser; progress is not linked to the signed-in account. CyberAware stores quiz scores only, not selected answers. The selected language preference is stored separately on the signed-in account.

| Endpoint | Request |
| --- | --- |
| `/api/awareness?learner_id=<UUID>&language=<code>` | `GET` localized lessons and quiz questions without answer keys; supported codes are `en`, `hi`, `kn`, `ta`, and `te`; the language defaults to the signed-in user's preference |
| `/api/awareness/language` | Authenticated `POST` JSON `{ "language": "hi" }` to save a language preference |
| `/api/awareness/<category>/viewed` | `POST` JSON `{ "learner_id": "<UUID>" }` to mark a lesson complete |
| `/api/awareness/<category>/quiz` | `POST` JSON with `learner_id` and an `answers` object mapping every question ID to its selected option index; returns score, explanations, and updated progress |

Supported categories are `phishing`, `digital-arrest`, and `malicious-application`. Detection results link to the corresponding lesson; elevated risk results recommend reviewing that topic's safety guidance. Progress is local to this Flask application's SQLite database and browser-generated ID.

To run the tests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

## API endpoints

All detection routes accept `POST` requests and return JSON.

| Endpoint | Request |
| --- | --- |
| `/government-help` | Public HTML directory of official government reporting and cybersecurity resources |
| `/api/detect/phishing` | `multipart/form-data` with optional `url`, `message`, and `qr-image` fields; JSON with `url` and/or `message` is also accepted |
| `/api/detect/qr` | `multipart/form-data` with a PNG, JPG/JPEG, or WebP `qr-image`; decoded HTTP(S) values use the same URL detector as `/api/detect/phishing` |
| `/api/detect/qr/content` | Authenticated JSON `{ "decoded_text": "..." }` for text decoded by the browser camera; HTTP(S) content uses the same URL detector |
| `/api/detect/digital-arrest` | JSON object with a `message` string |
| `/api/detect/malicious-application` | JSON object with `application_name` and a `permissions` array of supported `android.permission.*` identifiers; alternatively, multipart/form-data with an APK of at most 5 MiB for static manifest analysis |
| `/api/dashboard?learner_id=<UUID>` | `GET` current user's profile, URL/QR totals, category breakdown, recent scans, and that browser's quiz/learning progress; learner ID is optional |
| `/api/dashboard/scans/<id>` | `GET` one redacted scan report, only when it belongs to the signed-in user |
| `/api/awareness` | `GET` lessons and quizzes; optional browser-generated `learner_id` query parameter includes progress |
| `/api/awareness/<category>/viewed` | JSON object with a `learner_id` UUID |
| `/api/awareness/<category>/quiz` | JSON object with a `learner_id` UUID and an `answers` mapping of all question IDs to option indexes |
| `/health` | `GET` health check |

The phishing response includes the URL-only model prediction, risk band, rule-based reasons, per-URL results, local risk level, and the status of each external source; the model-based endpoint may return HTTP 503 when its authorized model artifact is unavailable. External checks are controlled by `check_external_reputation: true` in JSON or the optional form checkbox; the URL must be in the direct `url` field. The digital-arrest response includes a scam-like/ordinary text pattern, risk band, uncalibrated model score, rule indicators, safety recommendations, and limitations; its training examples remain synthetic, and its model-based endpoint may return HTTP 503 when its authorized artifact is unavailable. Malicious-application analysis uses `mode: "rules"` and returns a permission-exposure score, individual permission explanations, combination findings, and limitations. Validation and HTTP errors use `ok: false` and an `error` object containing a code and message. No model result is a confirmed finding of criminal activity.

## Production deployment (Render)

The production entry point is `wsgi:app`; `Procfile` supplies the Gunicorn command. A Linux Render Web Service is a possible host. The steps below are a deployment checklist, not evidence that CyberAware has been publicly deployed or that production hosting has been verified. Local code and test verification does not replace live-host testing of Render configuration, PostgreSQL and Redis connectivity, migrations, backups/restores, rate limits, or endpoint behavior. Model-based phishing and Digital Arrest detection also require separately supplied, authorized artifacts; without them, their endpoints may return HTTP 503. A fresh public checkout does not include those files and is not fully ready for deployment with all model-based detection enabled.

1. Push the application source to a private or appropriately controlled Git repository. Do not add or push the excluded active model files: their redistribution rights have not yet been verified. Arrange separately to provide authorized model artifacts to the deployment environment, outside the public repository. Review the files being pushed; do not include `.env`, SQLite files, logs, model artifacts, or any real/private training data. The starter CSVs in this project are synthetic.
2. Create a Python Web Service and select Python 3.12. Set the build command to `pip install -r requirements.txt`.
3. Set the start command to `gunicorn --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT wsgi:app`. Gunicorn is intentionally not installed on Windows; it is installed on Linux hosts.
4. Provision a PostgreSQL database and set `CYBERAWARE_DATABASE_URL` to its TLS-enabled connection URL in the host's secret manager. Do not set or rely on `CYBERAWARE_DATABASE` in this configuration. Run `alembic -c alembic.ini upgrade head` as a one-time/release migration step before routing requests to new workers. Do not put database credentials in build arguments or source control.
5. Provision a shared Redis service and set `CYBERAWARE_RATE_LIMIT_STORAGE_URL` to its private Redis URI in the host's secret manager. Production refuses to start with in-memory or missing rate-limit storage; in-memory counters are for development/testing only. If the Redis service is unavailable after startup, requests fail closed rather than bypassing limits.
6. Configure `APP_ENV=production`, `FLASK_DEBUG=false`, `LOG_LEVEL=INFO`, `CYBERAWARE_MAX_CONTENT_LENGTH=6291456`, and `APP_SECRET_KEY` (a long random secret) in the host's environment/secret manager. Review the default rate limits above and change them only after considering expected traffic. Configure `CYBERAWARE_TRUSTED_PROXY_HOPS` only for the exact trusted proxy chain, and only if that proxy removes or sanitizes user-supplied forwarded headers. Set optional API keys in the host's secret manager, not in the repository. Configure `/health` as the health-check path and use the host's HTTPS endpoint.
7. Deploy, confirm `/health` returns `{"status":"ok"}`, and test the dashboard and detection routes with non-sensitive sample inputs. Confirm the application connects to PostgreSQL and define a backup/retention policy before collecting real usage.

The application supports account registration, login, and account-scoped dashboard history; browser-based learning progress remains associated with a browser-generated UUID. The app does not store raw messages, URLs, QR payloads, app names, or selected permissions in scan history. Rate limits use a shared Redis backend in production and are keyed by client IP; validate the reverse-proxy IP configuration and expected thresholds before launch. Rate limiting does not replace privacy review, monitoring, or other abuse controls. Review the learner-ID model before scaling horizontally. Keep separately supplied, authorized model artifacts and their training/runtime library versions aligned. Set `CYBERAWARE_MODEL_DIR` to the same persistent artifact directory for both the web service and training jobs.

The app logs errors to the process output stream, which the host should retain with restricted access. Error responses do not include exception details. Do not enable Flask debug mode in production; do not log request bodies or submitted messages.

## Future Android application

The existing responsive frontend can be reused as a starting point for a Progressive Web App or wrapped with Capacitor for a thin Android shell. This is the quickest path, but it still requires mobile testing, accessible camera/file-picker integration, secure storage decisions, and Play Store policy review.

For a fuller native experience, build a Kotlin/Jetpack Compose or Flutter client that calls the existing Flask REST API over HTTPS. The current authentication uses browser session cookies; add and test a suitable token-based flow for native clients rather than embedding a shared credential. Keep model inference and provider API keys on the server; never embed provider credentials in the APK. Add user consent, rate limits, privacy notices, and data-retention controls before sending any user content. A native QR scanner should show the decoded destination for review and must not automatically open it.

Phishing URL inference uses a server-side serialized TF-IDF and URL-structure pipeline; the digital-arrest text classifier uses XGBoost/TF-IDF. Moving inference on-device would require a separate conversion and compatibility evaluation (for example, export supported components to ONNX and bundle the vectorizer/preprocessing consistently). Re-test quality, latency, memory use, and false-positive/false-negative behavior on representative data before relying on an offline model. Android permission review could later use Android's package metadata APIs with explicit user consent; do not execute APKs or silently inspect installed applications.

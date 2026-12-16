# Update: "Import data" mode + interface improvements

## What is new
* **Import data** (third mode next to Live capture and Replay demo): analyse EXISTING data.
  * Formats: CSV, TSV, TXT (delimiter auto-detected), JSON, JSON-lines, XLSX*, Parquet*, `.gz` of the text formats,
    and `.pcap/.pcapng` recordings (converted by the built-in flow extractor).  (*only if openpyxl / pyarrow is installed)
  * Automatic preparation before the model sees the data (`data_adapter.py`):
    column names of other tools are mapped to the model's (CIC-IDS2017 names such as "Total Fwd Packets",
    "Init_Win_bytes_forward", snake_case, extra spaces ...), text -> numbers, inf/NaN rows dropped, negative values dropped
    (training data had none), optional ms/s -> microseconds conversion, optional filling of missing features,
    label column mapped to the model's classes ("DoS attacks-Hulk" -> DoS), IPs / ports / timestamps kept.
  * A **preview** before running: how many of the 47 features were found, what was renamed, what is missing, label mapping,
    warnings (units look wrong, values outside the training range ...) and the exact numbers the model will receive.
  * A **data preparation report** after running (rows read / analysed / dropped, features found, filled features).
* **Evaluation card** when the data has true labels: accuracy, per-class precision / recall / F1, confusion matrix.
* Progress bar, drag & drop upload, remove uploaded files, "Export view" (CSV of what is filtered on screen),
  full-session CSV link, date shown for flows that are not from today, timeline that works for one-burst data.
* The page starts on **Import data** when the server cannot capture packets (e.g. on Render); Live capture is marked "local only".

## Files
* NEW      data_adapter.py
* CHANGED  server.py            (additive; see below)
* CHANGED  static/index.html, static/style.css, static/app.js
* NEW      examples/ (two small sample files to try the import)
* requirements.txt is UNCHANGED. No new required dependency. Optional: `openpyxl` (xlsx), `pyarrow` (parquet).

## Deployment safety (Render)
* Your deployment code in server.py is untouched: `parse_allowed_hosts`, `ALLOWED_HOSTS`, `.onrender.com` default,
  `HOST` / `PORT` handling, `--host/--port`, TrustedHost middleware, X-NIDS header check.
* Existing API is backward compatible: same endpoints, same request/response fields. Only ADDED:
  `GET /api/import/preview`, `DELETE /api/files`, `mode: "import"` in POST /api/start (+ optional fields time_unit, fill,
  label_col), `kind=data` in POST /api/upload, `data` list in GET /api/sources, optional `limit` in GET /api/live,
  extra keys `progress`/`prep` in /api/status and `import_max` in /api/model.
* New folder created at start-up next to sessions/ demo/ pcaps/: `imports/`.
* New module `data_adapter.py` sits in the same folder. If your Dockerfile copies files one by one, add it; if it copies
  the folder (COPY nids_app/ ...), nothing to do.
* Memory: each analysed flow costs about 1 KB of RAM while its session is open. The cap per import is
  `IMPORT_MAX_FLOWS` (environment variable, default 100000). On a 512 MB instance consider 30000-50000.
  Rows are processed in chunks with back-pressure, so a big file does not load into memory at once.
* Imports run in a background thread: no request waits for processing, so Render's request timeout is not an issue.
* Render's disk is ephemeral unless you attach a persistent disk: uploaded files and sessions disappear on redeploy.
  Point the data folder at the disk with `--data-dir`.
* Live capture cannot work on Render (no packet access): the server answers with a clear message; Import and Replay work.

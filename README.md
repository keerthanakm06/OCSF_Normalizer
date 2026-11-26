# OCSF Normalizer & Process-Tree Reconstructor

A full-stack demonstration that parses Sysmon JSON/JSONL and Zeek `conn.log`
TSV, normalizes both sources into OCSF 1.5.0 event structures, correlates
network activity to a Sysmon process, and returns nested process ancestry for
a Zeek connection UID.

The checked-in datasets include a mock lineage capture for the assignment demo
and a real capture for robustness testing:

- `data/mock_sysmon.jsonl` + `data/mock_conn.log` — the task's
  `explorer.exe -> cmd.exe -> powershell.exe -> C12345` example. Use these to
  demonstrate a full nested tree.
- `data/sysmon.json` — a mixed Windows event-log export (3,575 records from
  Sysmon, Security-Auditing, ESENT and other providers).
- `data/conn.log` — a 112-row Zeek `conn.log` from the same host/time window.
  Only two of its UIDs have a Sysmon Event ID 3 counterpart.

## Assignment features

- Parse Sysmon-style JSON Lines and mixed Windows event-log JSON exports.
- Parse Zeek `conn.log` TSV using its `#fields` and `#separator` declarations.
- Map Sysmon Event ID 1 to OCSF Process Activity (class 1007).
- Map Sysmon Event ID 3 and Zeek connections to OCSF Network Activity (class 4001).
- Validate required Base Event attributes, metadata, class-specific objects,
  important data types, and `type_uid` arithmetic.
- Correlate Sysmon network events to Zeek connections using the 5-tuple and
  timestamps (120-second default tolerance); compare host identity when both
  sources provide it.
- Skip non-Sysmon providers and unsupported Sysmon event IDs with per-record
  warnings instead of aborting the upload.
- Fall back to a unique-5-tuple match when the endpoint and sensor clocks
  clearly disagree (opt-in `allowTupleOnly`).
- Reconstruct `grandparent -> parent -> child -> network connection` as nested
  JSON for a supplied Zeek `network_uid`.
- Display the result and normalized events in a React dashboard.
- Include pytest tests for parsing, normalization, validation, correlation,
  and tree reconstruction.

## Project structure

```text
OCSF_Final_Project/
├── backend/
│   ├── src/
│   │   ├── parser.js
│   │   ├── normalizer.js
│   │   ├── ocsfValidator.js
│   │   ├── correlation.js
│   │   ├── treeBuilder.js
│   │   ├── store.js
│   │   └── server.js
│   ├── package.json
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── style.css
│   ├── index.html
│   ├── vite.config.js
│   └── package.json
├── data/
│   ├── sysmon.json
│   └── conn.log
├── docs/
│   └── ocsf-mapping.md
├── tests/
│   └── test_core.py
├── pytest.ini
└── requirements.txt
```

## Requirements

- Node.js 20 or newer (recommended)
- Python 3.10 or newer
- MongoDB Community Server (optional; memory storage is used if MongoDB is unavailable)

## Run on Windows PowerShell

Open the project folder in VS Code.

### 1. Backend setup

Open a terminal and run:

```powershell
cd backend
npm install
Copy-Item .env.example .env
```

Open `backend/.env`. For the default local setup, keep:

```env
PORT=5000
CLIENT_ORIGIN=http://localhost:5173
MONGODB_URI=mongodb://127.0.0.1:27017/ocsf_analyzer
```

If MongoDB is not installed or running, remove/leave blank the `MONGODB_URI` value; the application will use in-memory storage.

Start the backend:

```powershell
npm run dev
```

Expected message:

```text
OCSF API server running at http://localhost:5000
Allowed frontend origin: http://localhost:5173
```

Keep this terminal running.

### 2. Frontend setup

Open a **second terminal** in VS Code:

```powershell
cd frontend
npm install
npm run dev
```

Vite is configured to use port 5173. If port 5173 is already occupied, stop the old Vite process before starting this one.

Open:

```text
http://localhost:5173
```

### 3. Run automated tests

Open a **third terminal** at the project root:

```powershell
py -m pip install -r requirements.txt
py -m pytest -q
```

Node.js must be installed and available as `node` in PATH because pytest invokes the JavaScript modules.

## Demo steps

### Mock lineage capture (recommended for the task demo)

Use this pair to show the full `grandparent -> parent -> child -> socket` tree
required by the task, plus a suite of edge cases (deep chains, PID reuse,
orphan processes, multiple connections per process, tuple-only correlation,
ambiguous tuples, self-referential cycles, WEC-style `Message` fields,
space-separated UTC timestamps, unsupported event IDs, non-Sysmon channels,
unmatched UIDs, and tolerant parser skips).

1. In the dashboard, select `data/mock_sysmon.jsonl`.
2. Select `data/mock_conn.log`.
3. Click **Upload & Normalize**. Confirm 28 Sysmon records, 26 supported
   Sysmon events (14 Process Activity + 12 Network Activity), 12 Zeek
   events, 2 skipped Sysmon IDs (7 and 10), and 10 correlations
   (9 timestamp matches + 1 tuple-only).
4. Enter `C12345` as the Zeek Network UID (it also appears as a clickable chip).
5. Click **Reconstruct Tree**.
6. Confirm the nested tree:

```text
explorer.exe (PID 500)
└── cmd.exe (PID 900)
    └── powershell.exe (PID 1234)
        └── Network C12345 — 8.8.8.8:443 — tcp
```

Other UIDs worth querying:

- `C20001` — 4-level chain: `services.exe -> svchost.exe -> cmd.exe -> powershell.exe`
- `C30001` — PID reuse: builder picks the later `powershell.exe` instance
- `C40001` — orphan process (parent PID 9999 missing): single node
- `C50001` / `C50002` — two connections from the same `explorer.exe`
- `C60001` — tuple-only match (clocks 1 hour apart)
- `C70001` — ambiguous 5-tuple: **no** correlation, returns a warning
- `C80001` — self-referential parent: cycle is broken, single node
- `C90001` — WEC-style record (fields inside a `Message` string)
- `C91001` — space-separated `UtcTime` parsed as UTC
- `CNOPE` — no Sysmon counterpart: warning with available UIDs

`tests/test_core.py::test_mock_dataset_edge_cases` verifies all of the above.

### Inline fixtures (used by some pytest cases)

A few tests (`test_process_tree_matches_company_example`) still use inline
fixtures so they do not depend on external files. The mock dataset above is
the file-based counterpart of the same `C12345` example.

### Large capture (original 53,698-row dataset)

Use `data/metasploit_logonpasswords_lsass_memory_dump - Copy.json` (the full
export) with `data/conn.log` to exercise the ingestion path on a real
capture.

1. In the dashboard, select the 106 MB Sysmon JSONL file.
2. Select `data/conn.log`.
3. Click **Upload & Normalize**. Expect ~47,906 Sysmon records, 409 normalized
   Sysmon events (269 Process Activity + 140 Network Activity), 112 Zeek
   events, and **97 correlations**.
4. Query any correlated UID (for example `CX6po61SVaO8po0uh8`); the tree shows
   the generating process (e.g. `msedge.exe`, PID 7476). These trees are
   single-node because the endpoint and sensor clocks disagree by ~5.5 days,
   so the builder will not attach a process that was created after the network
   event it would have to explain.
5. `Cnsu5m395zFmE9ikp4` still has no Sysmon counterpart and returns the
   actionable warning.

> The 5.5-day clock drift and the lack of Event ID 1 records for most network
> PIDs mean this capture yields single-node trees. Use the mock pair above to
> demonstrate the nested `grandparent -> parent -> child -> socket` lineage.

1. In the dashboard, select `data/sysmon.json`.
2. Select `data/conn.log`.
3. Click **Upload & Normalize**.
4. Confirm the summary: 1,340 Sysmon records considered, 10 supported Sysmon
   events normalized (8 Process Activity + 2 Network Activity), 112 Zeek
   events normalized, and 2 correlations.
5. Enter `C5ezKH2fe1RCVUrfO6` as the Zeek Network UID.
6. Click **Reconstruct Tree**.
7. Confirm `svchost.exe` — PID 1048 — UDP `192.168.1.4:53`.
8. Repeat with `C5AJh44r8T5pC5LzVf` for the second matched connection.

> Only these two Zeek UIDs have a Sysmon Event ID 3 counterpart in this
> capture. Every other `conn.log` row (for example `Cnsu5m395zFmE9ikp4`,
> `192.168.1.41:52605`) has no endpoint network event, so its process ancestry
> cannot be reconstructed. Querying one of them returns a warning that names the
> UIDs that do have endpoint records; the dashboard also lists them as
> clickable chips after upload.

> The Sysmon `UtcTime` values in this capture are several days away from the
> `conn.log` timestamps, so the match is reported as `five_tuple_only`. The
> fallback only fires when the 5-tuple is unique, which both connections are.
> Because the capture has no Event ID 1 record for PID 1048, the real tree is a
> single `svchost.exe` node rather than a multi-level chain. Use the mock pair
> above to demonstrate nested lineage.

## API endpoints

- `GET /api/health` — backend status and target OCSF version.
- `POST /api/upload` — multipart upload with `sysmon` and `zeek` fields.
- `GET /api/events` — normalized events from the latest upload.
- `GET /api/connections` — Zeek connections and match status.
- `GET /api/tree/:uid` — nested process tree for a Zeek connection UID.

## Important implementation notes

- A Zeek UID identifies a connection; it is not a process ID. The project joins
  records using source/destination IPs, ports, protocol and timestamps.
- If both sources contain a host identity, correlation checks that they agree.
- The process-tree builder uses process-create records on the same host and
  chooses the latest process instance created no later than its child, reducing
  incorrect joins caused by PID reuse.
- Mixed Windows event exports are filtered to the
  `Microsoft-Windows-Sysmon/Operational` channel before normalization. Records
  from Security-Auditing, ESENT and other providers are ignored, so an unrelated
  EventID (for example ESENT `412`) can no longer abort the upload.
- Unsupported Sysmon event IDs (2, 5, 7, 8, 9, 10, 11, 12, 13, 15, 17, 18,
  22, 23, 26, 28, 29, ...) are counted and skipped in tolerant mode. Event IDs
  1 and 3 are normalized. (Event ID 22 DNS records are skipped because they
  carry no source port and therefore cannot be joined to `conn.log`.)
- Sysmon `UtcTime` strings without a `Z`/offset (`2023-08-16 04:53:48.446`) are
  treated as UTC. JavaScript would otherwise read them as local time.
- When endpoint and sensor clocks disagree beyond the tolerance, an opt-in
  `allowTupleOnly` fallback matches on a unique 5-tuple and reports
  `match_method: "five_tuple_only"`. The API enables it for uploads and tree
  queries; `correlate()` keeps the strict timestamp behaviour by default.
- Raw process information for Sysmon Network Activity is kept under `unmapped`
  because the OCSF Network Activity class does not define a top-level
  `process` field.
- MongoDB persistence stores the latest upload batch in 500-row chunks (raw
  records, normalized events, correlations and warning summary) so a 50k-row
  capture does not hit MongoDB's 16 MB per-document limit. If MongoDB is
  unavailable, the project falls back to memory. Large batches are always kept
  in server memory for the current session, even when persistence fails.
- Large captures: the default upload limit is 200 MB (`MAX_UPLOAD_MB` in
  `backend/.env`). A 53,698-row Sysmon export (~106 MB) was used for
  validation: 47,906 Sysmon records, 409 normalized Sysmon events
  (269 Process Activity + 140 Network Activity), 112 Zeek events, and 97
  correlations. The dashboard previews the first 1,000 normalized events; the
  complete set stays on the server and supports tree queries.

## OCSF validation scope

The project pins `metadata.version` to OCSF `1.5.0`. Its local validator checks
the required attributes and constraints used by these two event classes. It
is a targeted validator, not the full official OCSF schema validator. See
[`docs/ocsf-mapping.md`](docs/ocsf-mapping.md) for the mappings and scope.

For strict production certification, validate exported events with the official
OCSF schema tooling for the same schema version.

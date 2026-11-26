import "dotenv/config";

import express from "express";
import cors from "cors";
import multer from "multer";

import { parseSysmonJsonl, parseZeekTsv } from "./parser.js";
import {
  expandSysmonRecord,
  isSysmonRecord,
  normalizeSysmon,
  normalizeZeek,
} from "./normalizer.js";
import { validateOcsfEvents } from "./ocsfValidator.js";
import { correlate } from "./correlation.js";
import { buildProcessTree } from "./treeBuilder.js";
import { connect, saveBatch, loadLatestBatch, listEvents } from "./store.js";

const app = express();
const PORT = Number(process.env.PORT || 5000);
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";

// Real Windows event exports can be large. The default accepts captures up to
// 200 MB (about 100k JSONL rows); override with MAX_UPLOAD_MB when needed.
const MAX_UPLOAD_MB = Number(process.env.MAX_UPLOAD_MB || 200);
const MAX_UPLOAD_BYTES =
  (Number.isFinite(MAX_UPLOAD_MB) && MAX_UPLOAD_MB > 0 ? MAX_UPLOAD_MB : 200) *
  1024 *
  1024;

// The dashboard only renders a preview. Keeping the response bounded prevents
// a 50k-row capture from producing a multi-megabyte HTTP payload and freezing
// the browser; the full normalized set remains in server memory/MongoDB.
const EVENT_PREVIEW_LIMIT = Number(process.env.EVENT_PREVIEW_LIMIT || 1000);

app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json({ limit: "1mb" }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 2 },
});

let sysmonLogs = [];
let zeekLogs = [];
let normalizedEvents = [];
let correlations = [];

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    message: "OCSF Normalizer API is running",
    ocsf_version: "1.5.0",
  });
});

app.post(
  "/api/upload",
  upload.fields([
    { name: "sysmon", maxCount: 1 },
    { name: "zeek", maxCount: 1 },
  ]),
  async (req, res) => {
    try {
      const sysmonFile = req.files?.sysmon?.[0];
      const zeekFile = req.files?.zeek?.[0];

      if (!sysmonFile || !zeekFile) {
        return res.status(400).json({
          error: "Upload both the Sysmon JSONL file and the Zeek conn.log file.",
        });
      }

      const sysmonWarnings = [];
      const zeekWarnings = [];

      // Tolerant parsing: one malformed line is reported and skipped instead
      // of aborting the whole capture.
      const parsedSysmon = parseSysmonJsonl(sysmonFile.buffer.toString("utf8"), {
        strict: false,
        warnings: sysmonWarnings,
      });
      const parsedZeek = parseZeekTsv(zeekFile.buffer.toString("utf8"), {
        strict: false,
        warnings: zeekWarnings,
      });

      if (!parsedSysmon.length) {
        return res.status(400).json({
          error: "The Sysmon file contains no readable log records.",
          warnings: sysmonWarnings.slice(0, 10),
        });
      }
      if (!parsedZeek.length) {
        return res.status(400).json({
          error: "The Zeek file contains no connection records.",
          warnings: zeekWarnings.slice(0, 10),
        });
      }

      // Mixed Windows event-log exports contain Security, ESENT and other
      // providers. Keep only Sysmon records and merge any WEC-style
      // newline-delimited Message fields into the record.
      const sysmonRecords = parsedSysmon
        .filter(isSysmonRecord)
        .map(expandSysmonRecord);
      const nonSysmonRecords = parsedSysmon.length - sysmonRecords.length;

      if (!sysmonRecords.length) {
        return res.status(400).json({
          error:
            "The Sysmon file contains no Microsoft-Windows-Sysmon records. Select a Sysmon JSONL/JSON export.",
          warnings: sysmonWarnings.slice(0, 10),
        });
      }

      const sysmonEvents = [];
      const skippedEventIds = {};

      for (const record of sysmonRecords) {
        try {
          const event = normalizeSysmon(record, { strict: false });
          if (event) {
            sysmonEvents.push(event);
          } else {
            const id = Number(
              record.EventID ?? record.event_id ?? record.EventId,
            );
            const key = Number.isFinite(id) ? String(id) : "unknown";
            skippedEventIds[key] = (skippedEventIds[key] ?? 0) + 1;
          }
        } catch (error) {
          sysmonWarnings.push({
            source: "sysmon",
            reason: error.message,
          });
        }
      }

      const zeekEvents = [];
      for (const record of parsedZeek) {
        try {
          zeekEvents.push(normalizeZeek(record));
        } catch (error) {
          zeekWarnings.push({
            source: "zeek",
            uid: record.uid ?? null,
            reason: error.message,
          });
        }
      }

      if (!sysmonEvents.length) {
        return res.status(400).json({
          error:
            "No Sysmon Event ID 1 (Process Create) or Event ID 3 (Network Connection) records were found in the Sysmon file.",
          skipped_event_ids: skippedEventIds,
          warnings: sysmonWarnings.slice(0, 10),
        });
      }
      if (!zeekEvents.length) {
        return res.status(400).json({
          error: "No Zeek connection rows could be normalized.",
          warnings: zeekWarnings.slice(0, 10),
        });
      }

      // Real captures can have a drifting endpoint clock. The tuple-only
      // fallback is opt-in here and only fires for a unique 5-tuple.
      const matchedConnections = correlate(sysmonRecords, parsedZeek, {
        allowTupleOnly: true,
      });

      // Put the Zeek UID on the corresponding Sysmon Network Activity event.
      // The process details stay under `unmapped` because Network Activity
      // does not define a top-level `process` attribute in OCSF 1.5.0.
      for (const match of matchedConnections) {
        const event = sysmonEvents.find((item) => {
          const process = item.unmapped?.sysmon_process;
          return (
            item.class_uid === 4001 &&
            process?.pid === match.pid &&
            item.src_endpoint?.ip === match.source_ip &&
            item.src_endpoint?.port === match.source_port &&
            item.dst_endpoint?.ip === match.destination_ip &&
            item.dst_endpoint?.port === match.destination_port
          );
        });

        if (event) {
          event.connection_info = {
            ...event.connection_info,
            uid: match.network_uid,
          };
          event.unmapped = {
            ...event.unmapped,
            network_uid: match.network_uid,
          };
        }
      }

      const allEvents = [...sysmonEvents, ...zeekEvents];
      const validation = validateOcsfEvents(allEvents);

      if (!validation.valid) {
        return res.status(422).json({
          error: "One or more normalized events failed OCSF validation.",
          validation_errors: validation.errors,
          warnings: [...sysmonWarnings, ...zeekWarnings].slice(0, 10),
        });
      }

      const warningSummary = {
        total: sysmonWarnings.length + zeekWarnings.length,
        sysmon: sysmonWarnings.length,
        zeek: zeekWarnings.length,
        samples: [...sysmonWarnings, ...zeekWarnings].slice(0, 10),
      };

      const batch = {
        sysmonRecords,
        zeekRecords: parsedZeek,
        normalizedEvents: allEvents,
        correlations: matchedConnections,
        warnings: warningSummary,
        skippedEventIds,
      };

      await saveBatch(batch);

      sysmonLogs = sysmonRecords;
      zeekLogs = parsedZeek;
      normalizedEvents = allEvents;
      correlations = matchedConnections;

      return res.status(200).json({
        message: "Files uploaded, normalized, and validated successfully.",
        ocsf_version: "1.5.0",
        counts: {
          sysmon: sysmonRecords.length,
          sysmon_parsed: parsedSysmon.length,
          sysmon_normalized: sysmonEvents.length,
          sysmon_skipped: sysmonRecords.length - sysmonEvents.length,
          non_sysmon: nonSysmonRecords,
          zeek: parsedZeek.length,
          zeek_normalized: zeekEvents.length,
          normalized: allEvents.length,
          correlations: matchedConnections.length,
          warnings: warningSummary.total,
        },
        skipped_event_ids: skippedEventIds,
        warnings: warningSummary,
        validation: { valid: true, errors: [] },
        events: allEvents.slice(0, EVENT_PREVIEW_LIMIT),
        events_total: allEvents.length,
        events_truncated: allEvents.length > EVENT_PREVIEW_LIMIT,
        correlations: matchedConnections,
      });
    } catch (error) {
      console.error("Upload processing error:", error);
      return res.status(400).json({
        error: error.message || "Unable to process uploaded files.",
      });
    }
  },
);

app.get("/api/events", async (req, res) => {
  try {
    const events = normalizedEvents.length ? normalizedEvents : await listEvents();
    const requested = Number(req.query.limit);
    const limit =
      Number.isFinite(requested) && requested > 0
        ? Math.min(requested, events.length)
        : Math.min(EVENT_PREVIEW_LIMIT, events.length);
    return res.json({
      count: events.length,
      returned: limit,
      truncated: events.length > limit,
      events: events.slice(0, limit),
    });
  } catch (error) {
    console.error("Event retrieval error:", error);
    return res.status(500).json({ error: "Unable to retrieve normalized events." });
  }
});

app.get("/api/connections", (req, res) => {
  const connections = zeekLogs.map((connection) => ({
    uid: connection.uid,
    source: `${connection["id.orig_h"]}:${connection["id.orig_p"]}`,
    destination: `${connection["id.resp_h"]}:${connection["id.resp_p"]}`,
    protocol: connection.proto,
    matched: correlations.some((match) => match.network_uid === String(connection.uid)),
  }));

  return res.json({ count: connections.length, connections });
});

app.get("/api/tree/:uid", (req, res) => {
  try {
    const uid = String(req.params.uid || "").trim();
    if (!uid) return res.status(400).json({ error: "A network UID is required." });

    const tree = buildProcessTree(uid, sysmonLogs, zeekLogs, {
      allowTupleOnly: true,
    });

    if (tree.error) return res.status(404).json({ error: tree.error });
    if (!tree.process_tree) return res.status(200).json(tree);

    return res.json(tree);
  } catch (error) {
    console.error("Process tree error:", error);
    return res.status(500).json({ error: "Unable to reconstruct the process tree." });
  }
});

app.use((error, req, res, next) => {
  console.error("API error:", error);

  if (error instanceof multer.MulterError) {
    if (error.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({
        error: `Upload exceeds the ${MAX_UPLOAD_MB} MB limit. Set MAX_UPLOAD_MB to a larger value or split the capture.`,
      });
    }
    return res.status(400).json({ error: `Upload error: ${error.message}` });
  }

  return res.status(500).json({ error: "Internal server error." });
});

async function startServer() {
  await connect(process.env.MONGODB_URI);

  const latest = await loadLatestBatch();
  if (latest) {
    sysmonLogs = latest.sysmonRecords ?? [];
    zeekLogs = latest.zeekRecords ?? [];
    normalizedEvents = latest.normalizedEvents ?? [];
    correlations = latest.correlations ?? [];
    console.log(`Restored latest batch (${normalizedEvents.length} normalized events).`);
  }

  app.listen(PORT, () => {
    console.log(`OCSF API server running at http://localhost:${PORT}`);
    console.log(`Allowed frontend origin: ${CLIENT_ORIGIN}`);
  });
}

if (process.env.NODE_ENV !== "test") {
  startServer().catch((error) => {
    console.error("Server startup failed:", error);
    process.exit(1);
  });
}

export { app };

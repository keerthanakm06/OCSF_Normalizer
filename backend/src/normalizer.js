import {
  OCSF_VERSION,
  assertValidOcsfEvent,
} from "./ocsfValidator.js";

function firstDefined(...values) {
  return values.find(
    (value) => value !== undefined && value !== null && value !== "",
  );
}

function toNumberOrNull(value) {
  if (value === undefined || value === null || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

const TIMEZONE_LESS_TIMESTAMP =
  /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?$/;

/**
 * Convert ISO timestamps, Unix seconds, or Unix milliseconds to epoch ms.
 *
 * Sysmon writes `UtcTime` as `2023-08-16 04:53:48.446` — a UTC wall-clock
 * string with no `Z` or offset. JavaScript would otherwise interpret that as
 * local time, silently shifting correlation on any non-UTC machine. Such
 * timezone-less security timestamps are therefore parsed as UTC.
 */
export function toEpochMilliseconds(value) {
  if (value === undefined || value === null || value === "") return null;

  if (typeof value === "number" || /^-?\d+(\.\d+)?$/.test(String(value).trim())) {
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return null;
    return Math.abs(numeric) < 100000000000
      ? Math.round(numeric * 1000)
      : Math.round(numeric);
  }

  let text = String(value).trim();
  if (TIMEZONE_LESS_TIMESTAMP.test(text)) {
    text = `${text.replace(" ", "T")}Z`;
  }

  const parsed = Date.parse(text);
  return Number.isNaN(parsed) ? null : parsed;
}

export const SUPPORTED_SYSMON_EVENT_IDS = Object.freeze([1, 3]);

/**
 * True when a record belongs to a Sysmon channel (or carries no channel
 * metadata at all, as with the flat sample JSONL). Mixed Windows event-log
 * exports contain Security, ESENT and other providers whose EventIDs collide
 * with Sysmon's (for example ESENT EventID 412), so the channel must be
 * checked before normalization.
 */
export function isSysmonRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) return false;

  const channel = String(
    record.Channel ?? record.channel ?? "",
  ).toLowerCase();
  const source = String(
    record.SourceName ?? record.ProviderName ?? record.source_name ?? "",
  ).toLowerCase();

  if (!channel && !source) return true;
  return channel.includes("sysmon") || source.includes("sysmon");
}

/**
 * Windows Event Collector exports keep the useful Sysmon fields inside a
 * newline-delimited `Message` string. Merge those `Key: value` pairs into the
 * record without overwriting real top-level fields.
 */
export function expandSysmonRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return record;
  }
  if (typeof record.Message !== "string" || !record.Message.includes("\n")) {
    return record;
  }

  const expanded = { ...record };

  for (const rawLine of record.Message.split(/\r?\n/)) {
    const line = rawLine.trim();
    const separator = line.indexOf(": ");
    if (separator <= 0) continue;

    const key = line.slice(0, separator).trim();
    if (!key || /\s/.test(key)) continue;

    const value = line.slice(separator + 2).trim();
    const existing = expanded[key];
    if (existing !== undefined && existing !== null && existing !== "") continue;

    expanded[key] = value === "" || value === "-" ? null : value;
  }

  return expanded;
}

function basename(path) {
  if (!path) return null;
  return String(path).split(/[\\/]/).filter(Boolean).pop() ?? String(path);
}

function requireTimestamp(value, sourceLabel) {
  const time = toEpochMilliseconds(value);
  if (time === null) {
    throw new Error(`${sourceLabel} record is missing a valid timestamp.`);
  }
  return time;
}

function metadata(productName) {
  return {
    version: OCSF_VERSION,
    product: {
      name: productName,
    },
  };
}

function getHost(record) {
  return firstDefined(
    record.Computer,
    record.Hostname,
    record.HostName,
    record.host,
    record.host_name,
  );
}

function makeDevice(record) {
  const hostname = getHost(record);
  return {
    type_id: 0, // OCSF Endpoint Type: Unknown
    ...(hostname
      ? { hostname: String(hostname) }
      : { name: "Unknown device" }),
  };
}

function makeActor(record, parentPid) {
  const parentImage = firstDefined(
    record.ParentImage,
    record.parent_image,
    record.ParentProcessName,
  );

  if (parentPid !== null) {
    return {
      process: {
        pid: parentPid,
        ...(parentImage ? { name: basename(parentImage) } : {}),
        ...(parentImage ? { path: String(parentImage) } : {}),
      },
    };
  }

  // OCSF Actor has an at-least-one constraint. This explicitly marks the
  // actor as unavailable instead of inventing a process identifier.
  return { app_name: "Unknown actor" };
}

function makeEndpoint(ipValue, portValue) {
  const ip = firstDefined(ipValue);
  const port = toNumberOrNull(portValue);

  if (!ip) return undefined;
  if (portValue !== undefined && portValue !== null && portValue !== "" && port === null) {
    throw new Error(`Invalid network port: ${portValue}`);
  }
  if (port !== null && (port < 0 || port > 65535 || !Number.isInteger(port))) {
    throw new Error(`Network port must be an integer from 0 to 65535: ${portValue}`);
  }

  return {
    ip: String(ip),
    ...(port !== null ? { port } : {}),
  };
}

function baseEvent({
  classUid,
  className,
  categoryUid,
  categoryName,
  activityId,
  activityName,
  time,
  productName,
}) {
  return {
    class_uid: classUid,
    class_name: className,
    category_uid: categoryUid,
    category_name: categoryName,
    activity_id: activityId,
    activity_name: activityName,
    type_uid: classUid * 100 + activityId,
    severity_id: 0, // Unknown; source logs do not provide severity.
    time,
    metadata: metadata(productName),
  };
}

/**
 * Map Sysmon Event ID 1 to OCSF Process Activity: Launch.
 * Map Sysmon Event ID 3 to OCSF Network Activity: Open.
 *
 * In tolerant mode (`{ strict: false }`) unsupported Sysmon event IDs return
 * `null` so a mixed capture can be processed record by record.
 */
export function normalizeSysmon(record, options = {}) {
  const strict = options?.strict !== false;

  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new TypeError("Sysmon record must be an object.");
  }

  const expanded = expandSysmonRecord(record);

  // The task's illustrative record omits EventID; a bare process record is
  // treated as Process Create (Event ID 1) rather than rejected.
  const rawEventId = toNumberOrNull(
    firstDefined(expanded.EventID, expanded.event_id, expanded.EventId),
  );
  const eventId = rawEventId === null ? 1 : rawEventId;

  if (eventId !== 1 && eventId !== 3) {
    if (strict) {
      throw new Error(
        `Unsupported Sysmon EventID '${eventId}'. This task supports Event ID 1 (Process Create) and Event ID 3 (Network Connection).`,
      );
    }
    return null;
  }

  const time = requireTimestamp(
    firstDefined(
      expanded.UtcTime,
      expanded.Timestamp,
      expanded.timestamp,
      expanded.TimeCreated,
    ),
    `Sysmon Event ID ${eventId}`,
  );

  const pid = toNumberOrNull(
    firstDefined(expanded.ProcessId, expanded.ProcessID, expanded.process_id),
  );
  const parentPid = toNumberOrNull(
    firstDefined(
      expanded.ParentProcessId,
      expanded.ParentProcessID,
      expanded.parent_process_id,
    ),
  );
  const image = firstDefined(
    expanded.Image,
    expanded.image,
    expanded.ExecutablePath,
    expanded.executable,
  );
  const processName = basename(image);

  if (eventId === 1) {
    if (pid === null || !Number.isInteger(pid) || pid < 0) {
      throw new Error("Sysmon Event ID 1 requires a valid ProcessId.");
    }
    if (!processName) {
      throw new Error("Sysmon Event ID 1 requires an Image or executable path.");
    }

    const event = {
      ...baseEvent({
        classUid: 1007,
        className: "Process Activity",
        categoryUid: 1,
        categoryName: "System Activity",
        activityId: 1,
        activityName: "Launch",
        time,
        productName: "Sysmon",
      }),
      actor: makeActor(expanded, parentPid),
      device: makeDevice(expanded),
      process: {
        pid,
        name: processName,
        file: {
          path: String(image),
          name: processName,
        },
        ...(parentPid !== null
          ? { parent_process: { pid: parentPid } }
          : {}),
        created_time: time,
      },
      unmapped: {
        source: "Sysmon",
        original_event_id: eventId,
        ...(getHost(expanded) ? { host: String(getHost(expanded)) } : {}),
      },
    };

    return assertValidOcsfEvent(event);
  }

  const sourceIp = firstDefined(
    expanded.SourceIp,
    expanded.SourceIP,
    expanded.SourceAddress,
  );
  const destinationIp = firstDefined(
    expanded.DestinationIp,
    expanded.DestinationIP,
    expanded.DestinationAddress,
  );
  const srcEndpoint = makeEndpoint(
    sourceIp,
    firstDefined(expanded.SourcePort, expanded.SourcePortNumber),
  );
  const dstEndpoint = makeEndpoint(
    destinationIp,
    firstDefined(expanded.DestinationPort, expanded.DestinationPortNumber),
  );

  if (!srcEndpoint && !dstEndpoint) {
    throw new Error("Sysmon Event ID 3 requires at least one source or destination IP.");
  }

  const protocol = String(firstDefined(expanded.Protocol, "tcp")).toLowerCase();
  const event = {
    ...baseEvent({
      classUid: 4001,
      className: "Network Activity",
      categoryUid: 4,
      categoryName: "Network Activity",
      activityId: 1,
      activityName: "Open",
      time,
      productName: "Sysmon",
    }),
    ...(srcEndpoint ? { src_endpoint: srcEndpoint } : {}),
    ...(dstEndpoint ? { dst_endpoint: dstEndpoint } : {}),
    connection_info: {
      direction_id: 0, // Unknown direction; source log does not define OCSF direction.
      protocol_name: protocol,
    },
    unmapped: {
      source: "Sysmon",
      original_event_id: eventId,
      sysmon_process: {
        ...(pid !== null ? { pid } : {}),
        ...(parentPid !== null ? { parent_pid: parentPid } : {}),
        ...(processName ? { name: processName } : {}),
        ...(image ? { image: String(image) } : {}),
        ...(getHost(expanded) ? { host: String(getHost(expanded)) } : {}),
      },
    },
  };

  return assertValidOcsfEvent(event);
}

/** Map Zeek conn.log rows to OCSF Network Activity. */
export function normalizeZeek(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new TypeError("Zeek record must be an object.");
  }

  const time = requireTimestamp(record.ts, "Zeek conn.log");
  const uid = firstDefined(record.uid);
  const srcEndpoint = makeEndpoint(record["id.orig_h"], record["id.orig_p"]);
  const dstEndpoint = makeEndpoint(record["id.resp_h"], record["id.resp_p"]);

  if (!srcEndpoint || !dstEndpoint) {
    throw new Error("Zeek conn.log requires id.orig_h and id.resp_h.");
  }

  if (!uid) {
    throw new Error("Zeek conn.log requires a connection uid.");
  }

  const protocol = String(firstDefined(record.proto, "unknown")).toLowerCase();

  const event = {
    ...baseEvent({
      classUid: 4001,
      className: "Network Activity",
      categoryUid: 4,
      categoryName: "Network Activity",
      activityId: 1,
      activityName: "Open",
      time,
      productName: "Zeek",
    }),
    src_endpoint: srcEndpoint,
    dst_endpoint: dstEndpoint,
    connection_info: {
      direction_id: 0,
      protocol_name: protocol,
      uid: String(uid),
    },
    unmapped: {
      source: "Zeek",
      network_uid: String(uid),
    },
  };

  return assertValidOcsfEvent(event);
}

export { OCSF_VERSION };

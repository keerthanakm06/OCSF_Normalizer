import { correlate } from "./correlation.js";
import { toEpochMilliseconds } from "./normalizer.js";

function processName(path) {
  if (!path) return "unknown";
  return String(path).split(/[\\/]/).filter(Boolean).pop() ?? String(path);
}

function eventId(record) {
  return Number(record.EventID ?? record.event_id ?? record.EventId);
}

function pidOf(record) {
  const value = Number(record.ProcessId ?? record.ProcessID ?? record.process_id);
  return Number.isFinite(value) ? value : null;
}

function parentPidOf(record) {
  const value = Number(
    record.ParentProcessId ?? record.ParentProcessID ?? record.parent_process_id,
  );
  return Number.isFinite(value) ? value : null;
}

function hostOf(record) {
  return String(
    record.Computer ?? record.Hostname ?? record.HostName ?? record.host ?? "",
  ).trim().toLowerCase();
}

function timeOf(record) {
  const value =
    record.UtcTime ?? record.Timestamp ?? record.timestamp ?? record.TimeCreated;
  return toEpochMilliseconds(value);
}

function chooseProcessRecord(records, pid, host, beforeTime) {
  const candidates = records.filter((record) => {
    if (eventId(record) !== 1 || pidOf(record) !== pid) return false;

    const recordHost = hostOf(record);
    if (host && recordHost && host !== recordHost) return false;

    const created = timeOf(record);
    if (beforeTime !== null && created !== null && created > beforeTime) return false;

    return true;
  });

  candidates.sort((a, b) => {
    const aTime = timeOf(a);
    const bTime = timeOf(b);
    if (aTime === null && bTime === null) return 0;
    if (aTime === null) return 1;
    if (bTime === null) return -1;
    return bTime - aTime;
  });

  return candidates[0] ?? null;
}

/**
 * Accepts a Zeek network UID and returns the matching process ancestry.
 * Process creation records are resolved on the same host and, where timestamps
 * exist, only to process instances created no later than their child.
 */
export function buildProcessTree(networkUid, sysmonRecords, zeekRecords, options = {}) {
  if (!Array.isArray(sysmonRecords) || !Array.isArray(zeekRecords)) {
    throw new TypeError("buildProcessTree expects Sysmon and Zeek record arrays.");
  }

  const connection = zeekRecords.find(
    (record) => String(record.uid) === String(networkUid),
  );

  if (!connection) {
    return {
      network_uid: String(networkUid),
      error: `No Zeek connection found for UID ${networkUid}.`,
      process_tree: null,
    };
  }

  const matches = correlate(sysmonRecords, zeekRecords, options);
  const match = matches.find(
    (item) => item.network_uid === String(networkUid),
  );

  const source = `${connection["id.orig_h"] ?? "unknown"}:${connection["id.orig_p"] ?? "unknown"}`;
  const destination = `${connection["id.resp_h"] ?? "unknown"}:${connection["id.resp_p"] ?? "unknown"}`;
  const protocol = String(connection.proto ?? "unknown").toLowerCase();

  const networkConnection = {
    uid: String(connection.uid),
    source,
    destination,
    protocol,
  };

  if (!match) {
    const networkEventCount = sysmonRecords.filter(
      (record) => eventId(record) === 3,
    ).length;
    const availableUids = matches
      .map((item) => item.network_uid)
      .filter((uid) => uid !== String(networkUid));

    const reasons = [
      `The Zeek connection ${networkUid} (${source} -> ${destination} ${protocol}) has no matching Sysmon Event ID 3 record.`,
    ];

    if (networkEventCount === 0) {
      reasons.push("The uploaded Sysmon file contains no network connection events.");
    } else {
      reasons.push(
        `The Sysmon file contains ${networkEventCount} network connection event(s), but none share this 5-tuple.`,
      );
    }

    if (availableUids.length) {
      reasons.push(
        `Query a UID that has an endpoint record instead: ${availableUids
          .slice(0, 5)
          .join(", ")}.`,
      );
    } else {
      reasons.push(
        "No Zeek UID in this capture has a matching Sysmon endpoint record.",
      );
    }

    return {
      network_uid: String(networkUid),
      warning: reasons.join(" "),
      process_tree: null,
      network_connection: networkConnection,
    };
  }

  const networkRecord = sysmonRecords.find(
    (record) =>
      eventId(record) === 3 &&
      pidOf(record) === match.pid &&
      String(record.SourceIp ?? record.SourceIP ?? record.SourceAddress) === match.source_ip &&
      Number(record.SourcePort ?? record.SourcePortNumber) === match.source_port &&
      String(record.DestinationIp ?? record.DestinationIP ?? record.DestinationAddress) === match.destination_ip &&
      Number(record.DestinationPort ?? record.DestinationPortNumber) === match.destination_port,
  );

  const host = hostOf(networkRecord ?? {});
  const networkTime = match.timestamp;
  const chain = [];
  const visited = new Set();

  let currentPid = match.pid;
  let beforeTime = networkTime;

  while (Number.isInteger(currentPid) && currentPid >= 0 && !visited.has(currentPid)) {
    visited.add(currentPid);

    const processRecord = chooseProcessRecord(
      sysmonRecords,
      currentPid,
      host,
      beforeTime,
    );

    if (processRecord) {
      const image =
        processRecord.Image ??
        processRecord.image ??
        processRecord.ExecutablePath ??
        "";
      const createdTime = timeOf(processRecord);
      chain.unshift({
        pid: currentPid,
        process: processName(image),
        ...(image ? { executable: String(image) } : {}),
      });

      const parentPid = parentPidOf(processRecord);
      if (parentPid === null || parentPid === currentPid) break;

      currentPid = parentPid;
      beforeTime = createdTime;
      continue;
    }

    // If Event ID 1 is missing for the process that generated the connection,
    // preserve the process information from Event ID 3 rather than dropping it.
    if (currentPid === match.pid && networkRecord) {
      const image =
        networkRecord.Image ??
        networkRecord.image ??
        networkRecord.ExecutablePath ??
        match.image;
      chain.unshift({
        pid: currentPid,
        process: processName(image),
        ...(image ? { executable: String(image) } : {}),
      });
      const parentPid = parentPidOf(networkRecord);
      if (parentPid !== null && parentPid !== currentPid) {
        currentPid = parentPid;
        beforeTime = networkTime;
        continue;
      }
    }
    break;
  }

  if (!chain.length) {
    return {
      network_uid: String(networkUid),
      warning: "A matching network event was found, but no process ancestry could be reconstructed.",
      process_tree: null,
      network_connection: networkConnection,
    };
  }

  const root = {
    process: chain[0].process,
    pid: chain[0].pid,
    children: [],
  };

  let leaf = root;
  for (const item of chain.slice(1)) {
    const child = {
      process: item.process,
      pid: item.pid,
      children: [],
    };
    leaf.children.push(child);
    leaf = child;
  }

  delete leaf.children;
  leaf.network_connection = networkConnection;

  return {
    network_uid: String(networkUid),
    process_tree: root,
    correlation: {
      matched_pid: match.pid,
      delta_seconds: match.delta_seconds,
      match_method: match.match_method,
    },
  };
}

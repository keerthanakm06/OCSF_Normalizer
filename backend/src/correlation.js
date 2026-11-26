import { toEpochMilliseconds } from "./normalizer.js";

const text = (value) => String(value ?? "").trim().toLowerCase();
const finiteNumber = (value) => {
  if (value === undefined || value === null || value === "") return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
};

function sysmonTime(record) {
  return toEpochMilliseconds(
    record.UtcTime ?? record.Timestamp ?? record.timestamp ?? record.TimeCreated,
  );
}

function tupleKeyOf(record) {
  const sourceIp = record.SourceIp ?? record.SourceIP ?? record.SourceAddress;
  const sourcePort = finiteNumber(record.SourcePort ?? record.SourcePortNumber);
  const destinationIp =
    record.DestinationIp ?? record.DestinationIP ?? record.DestinationAddress;
  const destinationPort = finiteNumber(
    record.DestinationPort ?? record.DestinationPortNumber,
  );
  const protocol = text(record.Protocol ?? "tcp");

  if (
    !sourceIp ||
    sourcePort === null ||
    !destinationIp ||
    destinationPort === null
  ) {
    return null;
  }

  return [
    text(sourceIp),
    sourcePort,
    text(destinationIp),
    destinationPort,
    protocol,
  ].join("|");
}

function normalizeOptions(options) {
  if (typeof options === "number") {
    return { toleranceSeconds: options, allowTupleOnly: false };
  }

  if (options && typeof options === "object") {
    return {
      toleranceSeconds:
        options.toleranceSeconds === undefined ? 120 : options.toleranceSeconds,
      allowTupleOnly: options.allowTupleOnly === true,
    };
  }

  return { toleranceSeconds: 120, allowTupleOnly: false };
}

/**
 * Correlate Sysmon Event ID 3 records with Zeek conn.log rows.
 *
 * The primary join is the 5-tuple (source IP/port, destination IP/port,
 * protocol). If both records include timestamps, the closest candidate must
 * fall within toleranceSeconds. Hostnames are compared when both sources
 * provide them. Each Zeek UID is returned at most once, using the nearest
 * Sysmon candidate.
 *
 * `allowTupleOnly` enables a fallback for captures whose endpoint clock is
 * clearly out of sync with the network sensor (for example a Sysmon export
 * whose UtcTime values do not overlap the conn.log window). The fallback only
 * fires when the 5-tuple is unique among the Sysmon Event ID 3 records, so an
 * ambiguous tuple never produces a guessed link.
 */
export function correlate(sysmonRecords, zeekRecords, options = {}) {
  if (!Array.isArray(sysmonRecords) || !Array.isArray(zeekRecords)) {
    throw new TypeError("correlate expects Sysmon and Zeek record arrays.");
  }

  const { toleranceSeconds, allowTupleOnly } = normalizeOptions(options);
  if (!Number.isFinite(toleranceSeconds) || toleranceSeconds < 0) {
    throw new TypeError("toleranceSeconds must be a non-negative number.");
  }

  const networkEvents = sysmonRecords.filter(
    (record) => Number(record.EventID ?? record.event_id ?? record.EventId) === 3,
  );

  const tupleCounts = new Map();
  for (const record of networkEvents) {
    const key = tupleKeyOf(record);
    if (key) tupleCounts.set(key, (tupleCounts.get(key) ?? 0) + 1);
  }

  const matches = [];

  for (const zeek of zeekRecords) {
    if (!zeek.uid) continue;

    const candidates = [];

    for (const sysmon of networkEvents) {
      const sourceIp = sysmon.SourceIp ?? sysmon.SourceIP ?? sysmon.SourceAddress;
      const sourcePort = finiteNumber(sysmon.SourcePort ?? sysmon.SourcePortNumber);
      const destinationIp =
        sysmon.DestinationIp ?? sysmon.DestinationIP ?? sysmon.DestinationAddress;
      const destinationPort = finiteNumber(
        sysmon.DestinationPort ?? sysmon.DestinationPortNumber,
      );
      const protocol = sysmon.Protocol ?? "tcp";

      const pid = finiteNumber(
        sysmon.ProcessId ?? sysmon.ProcessID ?? sysmon.process_id,
      );

      if (
        !sourceIp ||
        sourcePort === null ||
        !destinationIp ||
        destinationPort === null ||
        pid === null
      ) {
        continue;
      }

      const tupleMatches =
        text(sourceIp) === text(zeek["id.orig_h"]) &&
        sourcePort === finiteNumber(zeek["id.orig_p"]) &&
        text(destinationIp) === text(zeek["id.resp_h"]) &&
        destinationPort === finiteNumber(zeek["id.resp_p"]) &&
        text(protocol) === text(zeek.proto);

      if (!tupleMatches) continue;

      const sysmonHost = text(
        sysmon.Computer ?? sysmon.Hostname ?? sysmon.HostName ?? sysmon.host,
      );
      const zeekHost = text(
        zeek.host ?? zeek.host_name ?? zeek.hostname ?? zeek.Computer,
      );
      if (sysmonHost && zeekHost && sysmonHost !== zeekHost) continue;

      const endpointTime = sysmonTime(sysmon);
      const zeekTime = toEpochMilliseconds(zeek.ts);
      let deltaSeconds = null;
      let matchMethod;

      if (endpointTime !== null && zeekTime !== null) {
        deltaSeconds = Math.abs(endpointTime - zeekTime) / 1000;

        if (deltaSeconds <= toleranceSeconds) {
          matchMethod = "five_tuple_and_timestamp";
        } else if (
          allowTupleOnly &&
          tupleCounts.get(tupleKeyOf(sysmon)) === 1
        ) {
          matchMethod = "five_tuple_only";
        } else {
          continue;
        }
      } else {
        matchMethod = "five_tuple_only";
      }

      candidates.push({
        network_uid: String(zeek.uid),
        pid,
        parent_pid: finiteNumber(
          sysmon.ParentProcessId ??
            sysmon.ParentProcessID ??
            sysmon.parent_process_id,
        ),
        image: sysmon.Image ?? sysmon.image ?? sysmon.ExecutablePath ?? "",
        host: sysmon.Computer ?? sysmon.Hostname ?? sysmon.HostName ?? sysmon.host ?? null,
        timestamp: endpointTime,
        delta_seconds: deltaSeconds,
        match_method: matchMethod,
        source_ip: String(sourceIp),
        source_port: sourcePort,
        destination_ip: String(destinationIp),
        destination_port: destinationPort,
        protocol: text(protocol),
      });
    }

    if (candidates.length) {
      candidates.sort((a, b) => {
        const aTimed = a.match_method === "five_tuple_and_timestamp" ? 0 : 1;
        const bTimed = b.match_method === "five_tuple_and_timestamp" ? 0 : 1;
        if (aTimed !== bTimed) return aTimed - bTimed;

        if (a.delta_seconds === null && b.delta_seconds === null) return 0;
        if (a.delta_seconds === null) return 1;
        if (b.delta_seconds === null) return -1;
        return a.delta_seconds - b.delta_seconds;
      });
      matches.push(candidates[0]);
    }
  }

  return matches;
}

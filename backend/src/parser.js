/**
 * Parsers for:
 *  - Sysmon-style JSON Lines (.jsonl) and mixed Windows event-log JSONL
 *  - Zeek conn.log TSV (using the #fields header)
 *
 * Both parsers default to strict mode so unit tests and callers that want
 * fail-fast behaviour keep it. Pass `{ strict: false }` (optionally with a
 * `warnings` array) to skip malformed lines instead of aborting the file.
 */

function warningSink(options) {
  const strict = options?.strict !== false;
  const warnings = Array.isArray(options?.warnings) ? options.warnings : null;

  return function report(source, line, reason) {
    if (warnings) warnings.push({ source, line, reason });
    if (strict) throw new Error(reason);
  };
}

export function parseSysmonJsonl(input, options = {}) {
  if (typeof input !== "string") {
    throw new TypeError("Sysmon input must be a UTF-8 string.");
  }

  const report = warningSink(options);
  const records = [];
  const lines = input.replace(/^\uFEFF/, "").split(/\r?\n/);

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].trim();

    if (!line || line.startsWith("#")) continue;

    let record;
    try {
      record = JSON.parse(line);
    } catch (error) {
      report(
        "sysmon",
        index + 1,
        `Invalid Sysmon JSON on line ${index + 1}: ${error.message}`,
      );
      continue;
    }

    if (!record || typeof record !== "object" || Array.isArray(record)) {
      report(
        "sysmon",
        index + 1,
        `Invalid Sysmon record on line ${index + 1}: expected a JSON object.`,
      );
      continue;
    }

    records.push(record);
  }

  return records;
}

function parseZeekSeparator(line) {
  const value = line.replace(/^#separator\s*/, "").trim();

  // Standard Zeek files use the escaped separator notation #separator \x09.
  if (value === "\\x09" || value === "\\t") return "\t";
  if (value === "\\x20") return " ";
  if (value === "\\x7c") return "|";

  // Also accept a literal tab or a one-character separator.
  if (value === "\t" || value.length === 1) return value;

  return null;
}

export function parseZeekTsv(input, options = {}) {
  if (typeof input !== "string") {
    throw new TypeError("Zeek input must be a UTF-8 string.");
  }

  const strict = options?.strict !== false;
  const report = warningSink(options);
  const lines = input.replace(/^\uFEFF/, "").split(/\r?\n/);
  let separator = "\t";
  let fields = null;
  const records = [];

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].replace(/\r$/, "");
    if (!line.trim()) continue;

    if (line.startsWith("#separator")) {
      const parsed = parseZeekSeparator(line);
      if (parsed === null) {
        const declared = line.replace(/^#separator\s*/, "").trim();
        report(
          "zeek",
          index + 1,
          `Unsupported Zeek separator declaration: ${declared}`,
        );
        separator = "\t";
      } else {
        separator = parsed;
      }
      continue;
    }

    if (line.startsWith("#fields")) {
      const header = line.slice("#fields".length).trimStart();
      fields = header.split(separator).map((field) => field.trim());

      if (!fields.length || fields.some((field) => !field)) {
        report("zeek", index + 1, `Invalid Zeek #fields header on line ${index + 1}.`);
        fields = null;
        continue;
      }
      if (new Set(fields).size !== fields.length) {
        report(
          "zeek",
          index + 1,
          `Duplicate field name in Zeek #fields on line ${index + 1}.`,
        );
        fields = null;
        continue;
      }
      continue;
    }

    // Zeek metadata lines (#types, #open, #close, #path, #version, etc.).
    if (line.startsWith("#")) continue;

    if (!fields) {
      if (strict) {
        throw new Error("Zeek TSV is missing its #fields header.");
      }
      // Every data row would be unparseable; report once and stop.
      report("zeek", index + 1, "Zeek TSV is missing its #fields header.");
      break;
    }

    const values = line.split(separator);
    if (values.length !== fields.length) {
      report(
        "zeek",
        index + 1,
        `Zeek field count mismatch on line ${index + 1}: expected ${fields.length}, received ${values.length}.`,
      );
      continue;
    }

    const record = {};
    fields.forEach((field, fieldIndex) => {
      const value = values[fieldIndex];
      record[field] =
        value === "-" || value === "(empty)" || value === "" ? null : value;
    });

    records.push(record);
  }

  if (!fields && strict) {
    throw new Error("Zeek TSV is missing its #fields header.");
  }

  return records;
}

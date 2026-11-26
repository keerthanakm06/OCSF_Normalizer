/**
 * Targeted OCSF 1.5.0 validator for the two event classes used by this task.
 *
 * This checks the required Base Event fields, class-specific required fields,
 * important nested object constraints, and the types used by this project.
 * It is intentionally explicit; it is not a replacement for the complete
 * official OCSF schema compiler/validator.
 */

import { isIP } from "node:net";

export const OCSF_VERSION = "1.5.0";

const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

function addIf(condition, errors, message) {
  if (condition) errors.push(message);
}

export function validateOcsfEvent(event) {
  const errors = [];

  if (!isObject(event)) {
    return { valid: false, errors: ["Event must be a JSON object."] };
  }

  const requiredBase = [
    "class_uid",
    "category_uid",
    "activity_id",
    "type_uid",
    "severity_id",
    "time",
    "metadata",
  ];

  for (const key of requiredBase) {
    addIf(
      event[key] === undefined || event[key] === null,
      errors,
      `Missing required Base Event attribute: ${key}.`,
    );
  }

  for (const key of ["class_uid", "category_uid", "activity_id", "type_uid", "severity_id", "time"]) {
    if (event[key] !== undefined && !Number.isInteger(event[key])) {
      errors.push(`${key} must be an integer.`);
    }
  }

  if (
    Number.isInteger(event.class_uid) &&
    Number.isInteger(event.activity_id) &&
    Number.isInteger(event.type_uid) &&
    event.type_uid !== event.class_uid * 100 + event.activity_id
  ) {
    errors.push("type_uid must equal class_uid * 100 + activity_id.");
  }

  if (!isObject(event.metadata)) {
    errors.push("metadata must be an object.");
  } else {
    if (typeof event.metadata.version !== "string" || !event.metadata.version) {
      errors.push("metadata.version must be a non-empty string.");
    }
    if (!isObject(event.metadata.product)) {
      errors.push("metadata.product must be an object.");
    } else if (
      typeof event.metadata.product.name !== "string" ||
      !event.metadata.product.name
    ) {
      errors.push("metadata.product.name must be a non-empty string.");
    }
  }

  if (event.class_uid === 1007) {
    if (event.category_uid !== 1) {
      errors.push("Process Activity category_uid must be 1 (System Activity).");
    }
    if (!isObject(event.process)) {
      errors.push("Process Activity requires a process object.");
    } else {
      const processHasIdentity =
        Number.isInteger(event.process.pid) ||
        (typeof event.process.uid === "string" && event.process.uid.length > 0) ||
        (typeof event.process.cpid === "string" && event.process.cpid.length > 0) ||
        (typeof event.process.name === "string" && event.process.name.length > 0) ||
        (typeof event.process.path === "string" && event.process.path.length > 0);
      addIf(!processHasIdentity, errors, "process must contain at least one process identifier.");
      if (event.process.pid !== undefined && !Number.isInteger(event.process.pid)) {
        errors.push("process.pid must be an integer.");
      }
      if (event.process.parent_process !== undefined) {
        if (!isObject(event.process.parent_process)) {
          errors.push("process.parent_process must be an object.");
        } else if (
          event.process.parent_process.pid !== undefined &&
          !Number.isInteger(event.process.parent_process.pid)
        ) {
          errors.push("process.parent_process.pid must be an integer.");
        }
      }
    }

    if (!isObject(event.actor)) {
      errors.push("Process Activity requires an actor object.");
    } else {
      const actorProcess = event.actor.process;
      const actorHasIdentity =
        isObject(actorProcess) ||
        isObject(event.actor.user) ||
        (typeof event.actor.app_name === "string" && event.actor.app_name.length > 0) ||
        (typeof event.actor.app_uid === "string" && event.actor.app_uid.length > 0) ||
        isObject(event.actor.session);
      addIf(!actorHasIdentity, errors, "actor must identify a process, user, app, or session.");
      if (isObject(actorProcess)) {
        const actorProcessHasIdentity =
          Number.isInteger(actorProcess.pid) ||
          (typeof actorProcess.uid === "string" && actorProcess.uid.length > 0) ||
          (typeof actorProcess.cpid === "string" && actorProcess.cpid.length > 0) ||
          (typeof actorProcess.name === "string" && actorProcess.name.length > 0) ||
          (typeof actorProcess.path === "string" && actorProcess.path.length > 0);
        addIf(!actorProcessHasIdentity, errors, "actor.process must contain a process identifier.");
      }
    }

    if (!isObject(event.device)) {
      errors.push("Process Activity requires a device object.");
    } else {
      if (!Number.isInteger(event.device.type_id)) {
        errors.push("device.type_id must be an integer.");
      }
      const deviceHasIdentity =
        (typeof event.device.hostname === "string" && event.device.hostname.length > 0) ||
        (typeof event.device.name === "string" && event.device.name.length > 0) ||
        (typeof event.device.uid === "string" && event.device.uid.length > 0) ||
        (typeof event.device.ip === "string" && event.device.ip.length > 0);
      addIf(!deviceHasIdentity, errors, "device must contain a hostname, name, uid, or IP.");
    }
  } else if (event.class_uid === 4001) {
    if (event.category_uid !== 4) {
      errors.push("Network Activity category_uid must be 4 (Network Activity).");
    }
    const hasSource = isObject(event.src_endpoint);
    const hasDestination = isObject(event.dst_endpoint);

    if (!hasSource && !hasDestination) {
      errors.push("Network Activity requires src_endpoint or dst_endpoint.");
    }

    for (const [label, endpoint] of [
      ["src_endpoint", event.src_endpoint],
      ["dst_endpoint", event.dst_endpoint],
    ]) {
      if (endpoint === undefined) continue;
      if (!isObject(endpoint)) {
        errors.push(`${label} must be an object.`);
        continue;
      }
      if (
        typeof endpoint.ip !== "string" &&
        typeof endpoint.hostname !== "string" &&
        typeof endpoint.name !== "string" &&
        typeof endpoint.uid !== "string"
      ) {
        errors.push(`${label} must identify the endpoint.`);
      }
      if (endpoint.ip !== undefined && (typeof endpoint.ip !== "string" || isIP(endpoint.ip) === 0)) {
        errors.push(`${label}.ip must be a valid IPv4 or IPv6 address.`);
      }
      if (
        endpoint.port !== undefined &&
        (!Number.isInteger(endpoint.port) || endpoint.port < 0 || endpoint.port > 65535)
      ) {
        errors.push(`${label}.port must be an integer from 0 to 65535.`);
      }
    }

    if (event.connection_info !== undefined) {
      if (!isObject(event.connection_info)) {
        errors.push("connection_info must be an object.");
      } else {
        if (!Number.isInteger(event.connection_info.direction_id)) {
          errors.push("connection_info.direction_id must be an integer.");
        }
        if (
          event.connection_info.protocol_name !== undefined &&
          typeof event.connection_info.protocol_name !== "string"
        ) {
          errors.push("connection_info.protocol_name must be a string.");
        }
        if (
          event.connection_info.uid !== undefined &&
          typeof event.connection_info.uid !== "string"
        ) {
          errors.push("connection_info.uid must be a string.");
        }
      }
    }
  } else {
    errors.push(`Unsupported OCSF class_uid: ${event.class_uid}.`);
  }

  return { valid: errors.length === 0, errors };
}

export function validateOcsfEvents(events) {
  if (!Array.isArray(events)) {
    return { valid: false, errors: ["Events must be an array."] };
  }

  const errors = [];
  events.forEach((event, index) => {
    const result = validateOcsfEvent(event);
    for (const error of result.errors) {
      errors.push(`Event ${index + 1}: ${error}`);
    }
  });

  return { valid: errors.length === 0, errors };
}

export function assertValidOcsfEvent(event) {
  const result = validateOcsfEvent(event);
  if (!result.valid) {
    throw new Error(`OCSF validation failed: ${result.errors.join(" ")}`);
  }
  return event;
}

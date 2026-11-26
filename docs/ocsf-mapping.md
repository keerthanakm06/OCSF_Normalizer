# OCSF mapping notes

This project pins its output metadata to **OCSF 1.5.0** so the mappings and
validation rules remain reproducible. The company task does not mandate a
particular OCSF version.

## Sysmon Event ID 1 — Process Create

Mapped to **Process Activity** (`class_uid: 1007`, `category_uid: 1`).

| Sysmon field | OCSF field |
|---|---|
| `UtcTime` | `time` (Unix epoch milliseconds) |
| `ProcessId` | `process.pid` |
| `Image` | `process.name`, `process.file.path`, `process.file.name` |
| `ParentProcessId` | `process.parent_process.pid` and `actor.process.pid` |
| `Computer` | `device.hostname` |
| source product | `metadata.product.name = "Sysmon"` |

The Process Activity event also includes the required `actor`, `device`, and
`process` objects inherited/defined by the OCSF 1.5.0 class hierarchy.

## Sysmon Event ID 3 — Network Connection

Mapped to **Network Activity** (`class_uid: 4001`, `category_uid: 4`).

| Sysmon field | OCSF field |
|---|---|
| `UtcTime` | `time` (Unix epoch milliseconds) |
| `SourceIp`, `SourcePort` | `src_endpoint.ip`, `src_endpoint.port` |
| `DestinationIp`, `DestinationPort` | `dst_endpoint.ip`, `dst_endpoint.port` |
| `Protocol` | `connection_info.protocol_name` |
| `ProcessId`, `ParentProcessId`, `Image` | `unmapped.sysmon_process` |

The Network Activity class does not define a top-level `process` attribute.
Therefore, Sysmon process linkage is retained under `unmapped` and used by the
correlation/tree modules.

## Zeek conn.log

Mapped to **Network Activity** (`class_uid: 4001`, `category_uid: 4`).

| Zeek field | OCSF field |
|---|---|
| `ts` | `time` (Unix epoch milliseconds) |
| `id.orig_h`, `id.orig_p` | `src_endpoint.ip`, `src_endpoint.port` |
| `id.resp_h`, `id.resp_p` | `dst_endpoint.ip`, `dst_endpoint.port` |
| `proto` | `connection_info.protocol_name` |
| `uid` | `connection_info.uid` and `unmapped.network_uid` |

## Common Base Event fields

All emitted events include `class_uid`, `category_uid`, `activity_id`,
`type_uid`, `severity_id`, `time`, and `metadata`. `type_uid` is calculated as
`class_uid * 100 + activity_id`. `severity_id: 0` means Unknown because the
provided sample logs do not contain a severity value. Network
`connection_info.direction_id: 0` means Unknown because the source records do
not provide a normalized direction.

## Validation scope

`backend/src/ocsfValidator.js` checks the required Base Event attributes,
metadata product/version, type UID arithmetic, class-specific required
objects, nested identifiers, and important numeric types/ranges for the two
classes used in this assignment.

This is a targeted validator for the project's mapping, not the complete
official OCSF schema compiler or a claim that every optional attribute,
enumeration, and nested object in all OCSF classes is validated.


## Official OCSF 1.5.0 source definitions used

- [Base Event](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/events/base_event.json)
- [System Activity base](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/events/system/system.json)
- [Process Activity](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/events/system/process_activity.json)
- [Network Activity base](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/events/network/network.json)
- [Network Activity](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/events/network/network_activity.json)
- [Metadata object](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/objects/metadata.json)
- [Network Connection Information object](https://github.com/ocsf/ocsf-schema/blob/v1.5.0/objects/network_connection_info.json)

The event classes and required attributes in these definitions are the basis
for the targeted validator shipped with this assignment project.

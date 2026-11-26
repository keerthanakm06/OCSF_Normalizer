import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"


def run_node(code):
    result = subprocess.run(
        ["node", "--input-type=module", "-e", code],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)


def test_sysmon_process_normalization_has_required_ocsf_fields():
    result = run_node(r"""
      import { normalizeSysmon } from './src/normalizer.js';
      const event = normalizeSysmon({
        EventID: 1, UtcTime: '2026-01-10T10:00:00Z',
        ProcessId: 12, ParentProcessId: 3,
        Image: 'C:/Windows/app.exe', Computer: 'WIN-01'
      });
      console.log(JSON.stringify(event));
    """)
    assert result["class_uid"] == 1007
    assert result["category_uid"] == 1
    assert result["activity_id"] == 1
    assert result["type_uid"] == 100701
    assert result["severity_id"] == 0
    assert isinstance(result["time"], int)
    assert result["metadata"]["version"] == "1.5.0"
    assert result["metadata"]["product"]["name"] == "Sysmon"
    assert result["process"]["pid"] == 12
    assert result["process"]["parent_process"]["pid"] == 3
    assert result["actor"]["process"]["pid"] == 3
    assert result["device"]["hostname"] == "WIN-01"


def test_sysmon_network_normalization_uses_unmapped_for_process_link():
    result = run_node(r"""
      import { normalizeSysmon } from './src/normalizer.js';
      const event = normalizeSysmon({
        EventID: 3, ProcessId: 12, ParentProcessId: 3,
        Image: 'C:/app.exe', SourceIp: '10.0.0.2', SourcePort: 51520,
        DestinationIp: '8.8.8.8', DestinationPort: 443,
        Protocol: 'tcp', UtcTime: '2026-01-10T10:03:00Z'
      });
      console.log(JSON.stringify(event));
    """)
    assert result["class_uid"] == 4001
    assert result["type_uid"] == 400101
    assert result["src_endpoint"]["ip"] == "10.0.0.2"
    assert result["dst_endpoint"]["port"] == 443
    assert result["connection_info"]["protocol_name"] == "tcp"
    assert result["connection_info"]["direction_id"] == 0
    assert result["unmapped"]["sysmon_process"]["pid"] == 12
    assert "process" not in result


def test_zeek_parse_and_normalization_maps_connection_uid():
    result = run_node(r"""
      import { parseZeekTsv } from './src/parser.js';
      import { normalizeZeek } from './src/normalizer.js';
      const input = '#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n1768039380.0\tU9\t1.1.1.1\t22\t8.8.8.8\t443\ttcp';
      const rows = parseZeekTsv(input);
      console.log(JSON.stringify({ count: rows.length, event: normalizeZeek(rows[0]) }));
    """)
    assert result["count"] == 1
    event = result["event"]
    assert event["class_uid"] == 4001
    assert event["connection_info"]["uid"] == "U9"
    assert event["connection_info"]["direction_id"] == 0
    assert event["dst_endpoint"]["port"] == 443
    assert event["time"] == 1768039380000


def test_ocsf_validator_rejects_missing_required_fields_and_wrong_types():
    result = run_node(r"""
      import { validateOcsfEvent } from './src/ocsfValidator.js';
      const invalid = {
        class_uid: 1007, category_uid: 1, activity_id: 1,
        type_uid: 100701, severity_id: '0', time: 'bad',
        metadata: { version: '1.5.0', product: { name: 'Sysmon' } },
        process: { pid: 4 }
      };
      console.log(JSON.stringify(validateOcsfEvent(invalid)));
    """)
    assert result["valid"] is False
    joined = " ".join(result["errors"])
    assert "severity_id must be an integer" in joined
    assert "time must be an integer" in joined
    assert "actor" in joined
    assert "device" in joined


def test_ocsf_validator_accepts_normalized_process_activity():
    result = run_node(r"""
      import { normalizeSysmon } from './src/normalizer.js';
      import { validateOcsfEvent } from './src/ocsfValidator.js';
      const event = normalizeSysmon({
        EventID: 1, UtcTime: '2026-01-10T10:00:00Z',
        ProcessId: 12, ParentProcessId: 3, Image: 'C:/app.exe'
      });
      console.log(JSON.stringify(validateOcsfEvent(event)));
    """)
    assert result["valid"] is True
    assert result["errors"] == []


def test_unsupported_sysmon_event_id_is_rejected():
    result = run_node(r"""
      import { normalizeSysmon } from './src/normalizer.js';
      try {
        normalizeSysmon({ EventID: 5, UtcTime: '2026-01-10T10:00:00Z' });
        console.log(JSON.stringify({ error: null }));
      } catch (error) {
        console.log(JSON.stringify({ error: error.message }));
      }
    """)
    assert "Unsupported Sysmon EventID" in result["error"]


def test_missing_timestamp_is_rejected():
    result = run_node(r"""
      import { normalizeZeek } from './src/normalizer.js';
      try {
        normalizeZeek({
          uid: 'U1', 'id.orig_h': '1.1.1.1', 'id.orig_p': '22',
          'id.resp_h': '8.8.8.8', 'id.resp_p': '443', proto: 'tcp'
        });
        console.log(JSON.stringify({ error: null }));
      } catch (error) {
        console.log(JSON.stringify({ error: error.message }));
      }
    """)
    assert "valid timestamp" in result["error"]


def test_correlation_matches_tuple_and_timestamp():
    result = run_node(r"""
      import { correlate } from './src/correlation.js';
      const sysmon = [
        { EventID: 1, UtcTime: '2026-01-10T10:00:00Z', ProcessId: 500,
          ParentProcessId: 100, Image: 'C:\\Windows\\explorer.exe',
          Computer: 'WIN-DEV-01' },
        { EventID: 1, UtcTime: '2026-01-10T10:01:00Z', ProcessId: 900,
          ParentProcessId: 500, Image: 'C:\\Windows\\System32\\cmd.exe',
          Computer: 'WIN-DEV-01' },
        { EventID: 1, UtcTime: '2026-01-10T10:02:00Z', ProcessId: 1234,
          ParentProcessId: 900,
          Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          Computer: 'WIN-DEV-01' },
        { EventID: 3, UtcTime: '2026-01-10T10:03:00Z', ProcessId: 1234,
          ParentProcessId: 900,
          Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          SourceIp: '192.168.1.10', SourcePort: 51520,
          DestinationIp: '8.8.8.8', DestinationPort: 443, Protocol: 'tcp',
          Computer: 'WIN-DEV-01' }
      ];
      const zeek = [{
        ts: '1768039380.0', uid: 'C12345', 'id.orig_h': '192.168.1.10',
        'id.orig_p': '51520', 'id.resp_h': '8.8.8.8', 'id.resp_p': '443',
        proto: 'tcp'
      }];
      console.log(JSON.stringify(correlate(sysmon, zeek)));
    """)
    assert len(result) == 1
    assert result[0]["network_uid"] == "C12345"
    assert result[0]["pid"] == 1234
    assert result[0]["delta_seconds"] == 0
    assert result[0]["match_method"] == "five_tuple_and_timestamp"


def test_correlation_does_not_match_wrong_destination_port():
    result = run_node(r"""
      import { correlate } from './src/correlation.js';
      const sysmon = [{
        EventID: 3, UtcTime: '2026-01-10T10:03:00Z', ProcessId: 12,
        SourceIp: '10.0.0.2', SourcePort: 50000,
        DestinationIp: '8.8.8.8', DestinationPort: 444, Protocol: 'tcp'
      }];
      const zeek = [{
        ts: '1768039380.0', uid: 'U1', 'id.orig_h': '10.0.0.2',
        'id.orig_p': '50000', 'id.resp_h': '8.8.8.8',
        'id.resp_p': '443', proto: 'tcp'
      }];
      console.log(JSON.stringify(correlate(sysmon, zeek)));
    """)
    assert result == []


def test_correlation_rejects_timestamp_outside_tolerance():
    result = run_node(r"""
      import { correlate } from './src/correlation.js';
      const sysmon = [{
        EventID: 3, UtcTime: '2026-01-10T10:10:00Z', ProcessId: 12,
        SourceIp: '10.0.0.2', SourcePort: 50000,
        DestinationIp: '8.8.8.8', DestinationPort: 443, Protocol: 'tcp'
      }];
      const zeek = [{
        ts: '1768039380.0', uid: 'U1', 'id.orig_h': '10.0.0.2',
        'id.orig_p': '50000', 'id.resp_h': '8.8.8.8',
        'id.resp_p': '443', proto: 'tcp'
      }];
      console.log(JSON.stringify(correlate(sysmon, zeek, 60)));
    """)
    assert result == []


def test_process_tree_matches_company_example():
    result = run_node(r"""
      import { buildProcessTree } from './src/treeBuilder.js';
      const sysmon = [
        { EventID: 1, UtcTime: '2026-01-10T10:00:00Z', ProcessId: 500,
          ParentProcessId: 100, Image: 'C:\\Windows\\explorer.exe',
          Computer: 'WIN-DEV-01' },
        { EventID: 1, UtcTime: '2026-01-10T10:01:00Z', ProcessId: 900,
          ParentProcessId: 500, Image: 'C:\\Windows\\System32\\cmd.exe',
          Computer: 'WIN-DEV-01' },
        { EventID: 1, UtcTime: '2026-01-10T10:02:00Z', ProcessId: 1234,
          ParentProcessId: 900,
          Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          Computer: 'WIN-DEV-01' },
        { EventID: 3, UtcTime: '2026-01-10T10:03:00Z', ProcessId: 1234,
          ParentProcessId: 900,
          Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          SourceIp: '192.168.1.10', SourcePort: 51520,
          DestinationIp: '8.8.8.8', DestinationPort: 443, Protocol: 'tcp',
          Computer: 'WIN-DEV-01' }
      ];
      const zeek = [{
        ts: '1768039380.0', uid: 'C12345', 'id.orig_h': '192.168.1.10',
        'id.orig_p': '51520', 'id.resp_h': '8.8.8.8', 'id.resp_p': '443',
        proto: 'tcp'
      }];
      console.log(JSON.stringify(buildProcessTree('C12345', sysmon, zeek)));
    """)
    root = result["process_tree"]
    assert result["network_uid"] == "C12345"
    assert root["process"] == "explorer.exe"
    command = root["children"][0]
    assert command["process"] == "cmd.exe"
    powershell = command["children"][0]
    assert powershell["process"] == "powershell.exe"
    assert powershell["pid"] == 1234
    assert powershell["network_connection"]["uid"] == "C12345"
    assert powershell["network_connection"]["destination"] == "8.8.8.8:443"
    assert powershell["network_connection"]["protocol"] == "tcp"


def test_process_tree_returns_error_for_unknown_uid():
    result = run_node(r"""
      import { buildProcessTree } from './src/treeBuilder.js';
      console.log(JSON.stringify(buildProcessTree('NOT-FOUND', [], [])));
    """)
    assert result["process_tree"] is None
    assert "No Zeek connection" in result["error"]


def test_bad_json_reports_correct_line():
    result = run_node(r"""
      import { parseSysmonJsonl } from './src/parser.js';
      try {
        parseSysmonJsonl('\ninvalid');
        console.log(JSON.stringify({ error: null }));
      } catch (error) {
        console.log(JSON.stringify({ error: error.message }));
      }
    """)
    assert "line 2" in result["error"].lower()


def test_zeek_rejects_wrong_field_count():
    result = run_node(r"""
      import { parseZeekTsv } from './src/parser.js';
      try {
        parseZeekTsv('#fields\tts\tuid\n1\tU1\textra');
        console.log(JSON.stringify({ error: null }));
      } catch (error) {
        console.log(JSON.stringify({ error: error.message }));
      }
    """)
    assert "field count mismatch" in result["error"].lower()


def test_zeek_parser_accepts_standard_separator_declaration():
    result = run_node(r"""
      import { parseZeekTsv } from './src/parser.js';
      const rows = parseZeekTsv('#separator \\x09\n#fields\tts\tuid\n1.0\tU1');
      console.log(JSON.stringify(rows));
    """)
    assert result == [{"ts": "1.0", "uid": "U1"}]


def test_space_separated_sysmon_utctime_is_parsed_as_utc():
    result = run_node(r"""
      import { normalizeSysmon } from './src/normalizer.js';
      const timeOf = (UtcTime) => normalizeSysmon({
        EventID: 1, UtcTime, ProcessId: 1, Image: 'C:/a.exe'
      }).time;
      console.log(JSON.stringify({
        spaced: timeOf('2026-01-10 10:00:00.000'),
        zulu: timeOf('2026-01-10T10:00:00Z')
      }));
    """)
    assert result["spaced"] == result["zulu"]


def test_missing_event_id_defaults_to_process_create():
    result = run_node(r"""
      import { normalizeSysmon } from './src/normalizer.js';
      const event = normalizeSysmon({
        UtcTime: '2026-01-10 10:00:00.000',
        ProcessId: 1234, ParentProcessId: 500,
        Image: 'C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'
      });
      console.log(JSON.stringify(event));
    """)
    assert result["class_uid"] == 1007
    assert result["process"]["pid"] == 1234


def test_tolerant_parser_skips_malformed_lines():
    result = run_node(r"""
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      const sysmonWarnings = [];
      const zeekWarnings = [];
      const sysmon = parseSysmonJsonl(
        '{"EventID":1}\nnot json\n{"EventID":3}',
        { strict: false, warnings: sysmonWarnings }
      );
      const zeek = parseZeekTsv(
        '#fields\tts\tuid\n1.0\tU1\n2.0\tU2\textra',
        { strict: false, warnings: zeekWarnings }
      );
      console.log(JSON.stringify({ sysmon, sysmonWarnings, zeek, zeekWarnings }));
    """)
    assert len(result["sysmon"]) == 2
    assert len(result["sysmonWarnings"]) == 1
    assert "line 2" in result["sysmonWarnings"][0]["reason"].lower()
    assert result["zeek"] == [{"ts": "1.0", "uid": "U1"}]
    assert len(result["zeekWarnings"]) == 1
    assert "field count mismatch" in result["zeekWarnings"][0]["reason"].lower()


def test_real_sysmon_dataset_normalizes_supported_events():
    result = run_node(r"""
      import fs from 'node:fs';
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      import {
        isSysmonRecord, expandSysmonRecord, normalizeSysmon, normalizeZeek
      } from './src/normalizer.js';
      import { validateOcsfEvents } from './src/ocsfValidator.js';

      const sysmonWarnings = [];
      const zeekWarnings = [];
      const raw = parseSysmonJsonl(
        fs.readFileSync('../data/sysmon.json', 'utf8'),
        { strict: false, warnings: sysmonWarnings }
      );
      const zeekRows = parseZeekTsv(
        fs.readFileSync('../data/conn.log', 'utf8'),
        { strict: false, warnings: zeekWarnings }
      );

      const sysmon = raw.filter(isSysmonRecord).map(expandSysmonRecord);
      const sysmonEvents = [];
      const skipped = {};
      for (const record of sysmon) {
        const event = normalizeSysmon(record, { strict: false });
        if (event) {
          sysmonEvents.push(event);
        } else {
          const id = String(record.EventID);
          skipped[id] = (skipped[id] ?? 0) + 1;
        }
      }
      const zeekEvents = zeekRows.map(normalizeZeek);
      const validation = validateOcsfEvents([...sysmonEvents, ...zeekEvents]);

      console.log(JSON.stringify({
        raw: raw.length,
        sysmonRecords: sysmon.length,
        nonSysmonRecords: raw.length - sysmon.length,
        sysmonEvents: sysmonEvents.length,
        processEvents: sysmonEvents.filter((e) => e.class_uid === 1007).length,
        networkEvents: sysmonEvents.filter((e) => e.class_uid === 4001).length,
        zeekRecords: zeekRows.length,
        zeekEvents: zeekEvents.length,
        skipped,
        esent412: raw.filter((r) => Number(r.EventID) === 412).length,
        valid: validation.valid,
        validationErrors: validation.errors.length,
        parseWarnings: sysmonWarnings.length + zeekWarnings.length
      }));
    """)
    assert result["raw"] == 3575
    assert result["sysmonRecords"] == 1340
    assert result["nonSysmonRecords"] == 2235
    assert result["esent412"] == 81
    assert result["sysmonEvents"] == 10
    assert result["processEvents"] == 8
    assert result["networkEvents"] == 2
    assert result["zeekRecords"] == 112
    assert result["zeekEvents"] == 112
    assert result["valid"] is True
    assert result["validationErrors"] == 0
    assert result["parseWarnings"] == 0
    # ESENT EventID 412 is filtered out by channel, not treated as a Sysmon ID.
    assert "412" not in result["skipped"]


def test_real_datasets_correlate_by_unique_tuple_when_clocks_drift():
    result = run_node(r"""
      import fs from 'node:fs';
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      import { isSysmonRecord, expandSysmonRecord } from './src/normalizer.js';
      import { correlate } from './src/correlation.js';

      const sysmon = parseSysmonJsonl(
        fs.readFileSync('../data/sysmon.json', 'utf8'),
        { strict: false }
      ).filter(isSysmonRecord).map(expandSysmonRecord);
      const zeek = parseZeekTsv(fs.readFileSync('../data/conn.log', 'utf8'));

      const matches = correlate(sysmon, zeek, { allowTupleOnly: true });
      console.log(JSON.stringify(matches.map((m) => ({
        network_uid: m.network_uid,
        pid: m.pid,
        match_method: m.match_method,
        source_ip: m.source_ip,
        source_port: m.source_port,
        destination_ip: m.destination_ip,
        destination_port: m.destination_port,
        protocol: m.protocol
      }))));
    """)
    assert len(result) == 2
    by_uid = {match["network_uid"]: match for match in result}
    assert set(by_uid) == {"C5ezKH2fe1RCVUrfO6", "C5AJh44r8T5pC5LzVf"}
    for match in result:
        assert match["pid"] == 1048
        assert match["match_method"] == "five_tuple_only"
        assert match["source_ip"] == "192.168.1.41"
        assert match["destination_ip"] == "192.168.1.4"
        assert match["destination_port"] == 53
        assert match["protocol"] == "udp"
    assert by_uid["C5ezKH2fe1RCVUrfO6"]["source_port"] == 63829
    assert by_uid["C5AJh44r8T5pC5LzVf"]["source_port"] == 61988


def test_real_dataset_process_tree_for_matched_connection():
    result = run_node(r"""
      import fs from 'node:fs';
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      import { isSysmonRecord, expandSysmonRecord } from './src/normalizer.js';
      import { buildProcessTree } from './src/treeBuilder.js';

      const sysmon = parseSysmonJsonl(
        fs.readFileSync('../data/sysmon.json', 'utf8'),
        { strict: false }
      ).filter(isSysmonRecord).map(expandSysmonRecord);
      const zeek = parseZeekTsv(fs.readFileSync('../data/conn.log', 'utf8'));

      console.log(JSON.stringify(buildProcessTree(
        'C5ezKH2fe1RCVUrfO6', sysmon, zeek, { allowTupleOnly: true }
      )));
    """)
    root = result["process_tree"]
    assert result["network_uid"] == "C5ezKH2fe1RCVUrfO6"
    assert root["process"] == "svchost.exe"
    assert root["pid"] == 1048
    assert root["network_connection"]["uid"] == "C5ezKH2fe1RCVUrfO6"
    assert root["network_connection"]["destination"] == "192.168.1.4:53"
    assert root["network_connection"]["protocol"] == "udp"
    assert result["correlation"]["match_method"] == "five_tuple_only"


def test_real_dataset_unmatched_uid_explains_available_uids():
    result = run_node(r"""
      import fs from 'node:fs';
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      import { isSysmonRecord, expandSysmonRecord } from './src/normalizer.js';
      import { buildProcessTree } from './src/treeBuilder.js';

      const sysmon = parseSysmonJsonl(
        fs.readFileSync('../data/sysmon.json', 'utf8'),
        { strict: false }
      ).filter(isSysmonRecord).map(expandSysmonRecord);
      const zeek = parseZeekTsv(fs.readFileSync('../data/conn.log', 'utf8'));

      console.log(JSON.stringify(buildProcessTree(
        'Cnsu5m395zFmE9ikp4', sysmon, zeek, { allowTupleOnly: true }
      )));
    """)
    assert result["process_tree"] is None
    assert result["network_uid"] == "Cnsu5m395zFmE9ikp4"
    assert result["network_connection"]["source"] == "192.168.1.41:52605"
    assert result["network_connection"]["destination"] == "192.168.1.4:53"
    assert "no matching Sysmon Event ID 3 record" in result["warning"]
    assert "C5ezKH2fe1RCVUrfO6" in result["warning"]
    assert "C5AJh44r8T5pC5LzVf" in result["warning"]


def test_mock_dataset_reconstructs_nested_process_tree():
    result = run_node(r"""
      import fs from 'node:fs';
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      import { isSysmonRecord, expandSysmonRecord, normalizeSysmon, normalizeZeek } from './src/normalizer.js';
      import { correlate } from './src/correlation.js';
      import { buildProcessTree } from './src/treeBuilder.js';

      const sysmon = parseSysmonJsonl(
        fs.readFileSync('../data/mock_sysmon.jsonl', 'utf8'),
        { strict: false }
      ).filter(isSysmonRecord).map(expandSysmonRecord);
      const zeek = parseZeekTsv(
        fs.readFileSync('../data/mock_conn.log', 'utf8'),
        { strict: false }
      );

      const sysmonEvents = sysmon
        .map((record) => normalizeSysmon(record, { strict: false }))
        .filter((event) => event !== null);
      const zeekEvents = zeek
        .map((record) => { try { return normalizeZeek(record); } catch (e) { return null; } })
        .filter((event) => event !== null);
      const matches = correlate(sysmon, zeek);
      const tree = buildProcessTree('C12345', sysmon, zeek);

      console.log(JSON.stringify({
        sysmon_parsed: sysmon.length,
        sysmon_events: sysmonEvents.length,
        zeek_parsed: zeek.length,
        zeek_events: zeekEvents.length,
        matches,
        tree
      }));
    """)
    assert result["sysmon_parsed"] == 28
    assert result["sysmon_events"] == 26
    assert result["zeek_parsed"] == 13
    assert result["zeek_events"] == 12
    assert len(result["matches"]) == 9

    root = result["tree"]["process_tree"]
    assert result["tree"]["network_uid"] == "C12345"
    assert root["process"] == "explorer.exe"
    assert root["pid"] == 500

    command = root["children"][0]
    assert command["process"] == "cmd.exe"
    assert command["pid"] == 900

    powershell = command["children"][0]
    assert powershell["process"] == "powershell.exe"
    assert powershell["pid"] == 1234
    assert powershell["network_connection"]["uid"] == "C12345"
    assert powershell["network_connection"]["destination"] == "8.8.8.8:443"
    assert powershell["network_connection"]["protocol"] == "tcp"


def test_mock_dataset_edge_cases():
    result = run_node(r"""
      import fs from 'node:fs';
      import { parseSysmonJsonl, parseZeekTsv } from './src/parser.js';
      import { isSysmonRecord, expandSysmonRecord } from './src/normalizer.js';
      import { correlate } from './src/correlation.js';
      import { buildProcessTree } from './src/treeBuilder.js';

      const sysmon = parseSysmonJsonl(
        fs.readFileSync('../data/mock_sysmon.jsonl', 'utf8'),
        { strict: false }
      ).filter(isSysmonRecord).map(expandSysmonRecord);
      const zeek = parseZeekTsv(
        fs.readFileSync('../data/mock_conn.log', 'utf8'),
        { strict: false }
      );

      const uids = ['C20001', 'C30001', 'C40001', 'C50001', 'C50002',
        'C60001', 'C70001', 'C80001', 'C90001', 'C91001', 'CNOPE'];

      const trees = {};
      for (const uid of uids) {
        trees[uid] = buildProcessTree(uid, sysmon, zeek, { allowTupleOnly: true });
      }

      const matchesStrict = correlate(sysmon, zeek);
      const matchesTuple = correlate(sysmon, zeek, { allowTupleOnly: true });

      const depthOf = (tree) => {
        let d = 0, node = tree?.process_tree;
        while (node) { d++; node = node.children?.[0]; }
        return d;
      };
      const nodeNames = (tree) => {
        const names = [];
        let node = tree?.process_tree;
        while (node) { names.push(node.process); node = node.children?.[0]; }
        return names;
      };

      console.log(JSON.stringify({
        deep: { depth: depthOf(trees['C20001']), names: nodeNames(trees['C20001']) },
        reuse: { depth: depthOf(trees['C30001']), names: nodeNames(trees['C30001']) },
        orphan: { depth: depthOf(trees['C40001']), names: nodeNames(trees['C40001']) },
        multi1: { depth: depthOf(trees['C50001']), names: nodeNames(trees['C50001']), dest: trees['C50001']?.process_tree?.network_connection?.destination },
        multi2: { depth: depthOf(trees['C50002']), names: nodeNames(trees['C50002']), dest: trees['C50002']?.process_tree?.network_connection?.destination },
        tupleOnly: { depth: depthOf(trees['C60001']), names: nodeNames(trees['C60001']), method: trees['C60001']?.correlation?.match_method },
        ambiguous: { hasTree: !!trees['C70001']?.process_tree, warning: trees['C70001']?.warning },
        cycle: { depth: depthOf(trees['C80001']), names: nodeNames(trees['C80001']) },
        wec: { depth: depthOf(trees['C90001']), names: nodeNames(trees['C90001']) },
        space: { depth: depthOf(trees['C91001']), names: nodeNames(trees['C91001']) },
        nope: { hasTree: !!trees['CNOPE']?.process_tree, warning: trees['CNOPE']?.warning },
        strictMatches: matchesStrict.length,
        tupleMatches: matchesTuple.length,
      }));
    """)
    r = result
    assert r["deep"]["depth"] == 4
    assert r["deep"]["names"] == ["services.exe", "svchost.exe", "cmd.exe", "powershell.exe"]
    assert r["reuse"]["depth"] == 3
    assert r["reuse"]["names"] == ["explorer.exe", "cmd.exe", "powershell.exe"]
    assert r["orphan"]["depth"] == 1
    assert r["orphan"]["names"] == ["malware.exe"]
    assert r["multi1"]["depth"] == 1
    assert r["multi1"]["dest"] == "8.8.8.8:80"
    assert r["multi2"]["depth"] == 1
    assert r["multi2"]["dest"] == "8.8.8.8:443"
    assert r["tupleOnly"]["depth"] == 1
    assert r["tupleOnly"]["method"] == "five_tuple_only"
    assert r["ambiguous"]["hasTree"] is False
    assert r["ambiguous"]["warning"] is not None
    assert r["cycle"]["depth"] == 1
    assert r["cycle"]["names"] == ["loop.exe"]
    assert r["wec"]["depth"] == 2
    assert r["wec"]["names"] == ["explorer.exe", "wec.exe"]
    assert r["space"]["depth"] == 2
    assert r["space"]["names"] == ["explorer.exe", "space.exe"]
    assert r["nope"]["hasTree"] is False
    assert r["nope"]["warning"] is not None
    assert r["strictMatches"] == 9
    assert r["tupleMatches"] == 10

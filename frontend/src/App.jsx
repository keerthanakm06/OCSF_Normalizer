import React, { useMemo, useState } from "react";
import axios from "axios";
import ReactFlow, { Background, Controls } from "reactflow";
import "reactflow/dist/style.css";

const API = import.meta.env.VITE_API_URL || "http://localhost:5000/api";

function displayTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function getProcess(event) {
  if (event.process) return event.process;
  return event.unmapped?.sysmon_process ?? null;
}

function createGraph(root) {
  const nodes = [];
  const edges = [];
  let nextId = 0;

  function walk(process, parentId, x, y) {
    const id = `node-${nextId++}`;
    nodes.push({
      id,
      position: { x, y },
      data: { label: `${process.process}\nPID ${process.pid}` },
      style: {
        whiteSpace: "pre-line",
        padding: 12,
        border: "1px solid #60a5fa",
        borderRadius: 8,
        background: "#eff6ff",
        minWidth: 130,
        textAlign: "center",
      },
    });

    if (parentId) {
      edges.push({ id: `edge-${parentId}-${id}`, source: parentId, target: id });
    }

    if (process.network_connection) {
      const networkId = `node-${nextId++}`;
      const connection = process.network_connection;
      nodes.push({
        id: networkId,
        position: { x: x + 20, y: y + 105 },
        data: {
          label: `Network ${connection.uid}\n${connection.destination}\n${connection.protocol}`,
        },
        style: {
          whiteSpace: "pre-line",
          padding: 10,
          background: "#dcfce7",
          border: "1px solid #86efac",
          borderRadius: 8,
          textAlign: "center",
        },
      });
      edges.push({ id: `edge-${id}-${networkId}`, source: id, target: networkId });
    }

    (process.children ?? []).forEach((child, index) => {
      walk(child, id, x + 190, y + index * 100 + 100);
    });
  }

  walk(root, null, 30, 30);
  return { nodes, edges };
}

export default function App() {
  const [sysmonFile, setSysmonFile] = useState(null);
  const [zeekFile, setZeekFile] = useState(null);
  const [events, setEvents] = useState([]);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [uid, setUid] = useState("C5ezKH2fe1RCVUrfO6");
  const [tree, setTree] = useState(null);
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("info");
  const [loadingUpload, setLoadingUpload] = useState(false);
  const [loadingTree, setLoadingTree] = useState(false);
  const [counts, setCounts] = useState(null);
  const [skippedIds, setSkippedIds] = useState(null);
  const [correlations, setCorrelations] = useState([]);
  const [showJson, setShowJson] = useState(false);

  const graph = useMemo(
    () => (tree?.process_tree ? createGraph(tree.process_tree) : { nodes: [], edges: [] }),
    [tree],
  );

  async function upload() {
    if (!sysmonFile || !zeekFile) {
      setMessage("Please select both the Sysmon JSON/JSONL and Zeek conn.log files.");
      setMessageType("error");
      return;
    }

    const formData = new FormData();
    formData.append("sysmon", sysmonFile);
    formData.append("zeek", zeekFile);

    setLoadingUpload(true);
    setTree(null);

    try {
      const response = await axios.post(`${API}/upload`, formData);
      setEvents(response.data.events ?? []);
      setEventsTotal(
        response.data.events_total ?? response.data.events?.length ?? 0,
      );
      setCounts(response.data.counts ?? null);
      setSkippedIds(response.data.skipped_event_ids ?? null);
      setCorrelations(response.data.correlations ?? []);
      const warnings = response.data.warnings?.total ?? 0;
      setMessage(
        `Upload and OCSF validation successful. ${response.data.counts.normalized} events normalized; ${response.data.counts.correlations} network connection(s) correlated${warnings ? `; ${warnings} record(s) reported warnings` : ""}.`,
      );
      setMessageType("success");
    } catch (error) {
      const detail =
        error.response?.data?.validation_errors?.join(" ") ||
        error.response?.data?.error ||
        error.message;
      setMessage(`Upload failed: ${detail}`);
      setMessageType("error");
    } finally {
      setLoadingUpload(false);
    }
  }

  function downloadEvents() {
    if (!events.length) return;
    const blob = new Blob([JSON.stringify(events, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "normalized-events.json";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  async function queryTree(targetUid = uid) {
    const requestedUid = String(targetUid ?? "").trim();
    if (!requestedUid) {
      setMessage("Enter a Zeek network UID.");
      setMessageType("error");
      return;
    }

    setUid(requestedUid);
    setLoadingTree(true);
    try {
      const response = await axios.get(
        `${API}/tree/${encodeURIComponent(requestedUid)}`,
      );
      setTree(response.data);
      if (response.data.process_tree) {
        setMessage(`Process tree reconstructed for network UID ${requestedUid}.`);
        setMessageType("success");
      } else {
        setMessage(response.data.warning || "No process tree could be reconstructed.");
        setMessageType("warning");
      }
    } catch (error) {
      setTree(null);
      setMessage(error.response?.data?.error || "Unable to query the backend.");
      setMessageType("error");
    } finally {
      setLoadingTree(false);
    }
  }

  return (
    <>
      <header>
        <div className="header-inner">
          <h1>🛡 OCSF Security Log Analyzer</h1>
          <p>Normalize security logs and investigate process ancestry</p>
          <span className="version">OCSF schema target: 1.5.0</span>
        </div>
      </header>

      <main>
        <div className="columns">
          <section className="panel">
            <h2>1. Upload log files</h2>
            <label>
              Sysmon JSON / JSONL
              <input
                type="file"
                accept=".jsonl,.json,.txt"
                onChange={(event) => setSysmonFile(event.target.files?.[0] ?? null)}
              />
            </label>
            <label>
              Zeek conn.log (TSV)
              <input
                type="file"
                accept=".log,.tsv,.txt"
                onChange={(event) => setZeekFile(event.target.files?.[0] ?? null)}
              />
            </label>
            <button onClick={upload} disabled={loadingUpload}>
              {loadingUpload ? "Uploading..." : "Upload & Normalize"}
            </button>
          </section>

          <section className="panel">
            <h2>2. Query network connection</h2>
            <label>
              Zeek Network UID
              <input
                value={uid}
                onChange={(event) => setUid(event.target.value)}
                placeholder="Example: C5ezKH2fe1RCVUrfO6"
              />
            </label>
            <button onClick={() => queryTree()} disabled={loadingTree}>
              {loadingTree ? "Reconstructing..." : "Reconstruct Tree"}
            </button>
            <p className="hint">
              Upload both files before querying a connection. Mock lineage:{" "}
              <code>C12345</code>. Real capture: <code>C5ezKH2fe1RCVUrfO6</code>.
            </p>
            {correlations.length > 0 && (
              <div className="uid-list">
                <p className="hint">
                  Connections with a Sysmon endpoint record (click to query):
                </p>
                <div className="uid-chips">
                  {correlations.slice(0, 12).map((match) => (
                    <button
                      key={match.network_uid}
                      type="button"
                      className="uid-chip"
                      onClick={() => queryTree(match.network_uid)}
                      disabled={loadingTree}
                      title={`PID ${match.pid} · ${match.match_method}`}
                    >
                      {match.network_uid} · PID {match.pid}
                    </button>
                  ))}
                </div>
                {correlations.length > 12 && (
                  <p className="hint">
                    Showing 12 of {correlations.length} correlated connections.
                    Use the input box or GET /api/connections for the full list.
                  </p>
                )}
              </div>
            )}
          </section>
        </div>

        {message && <div className={`status ${messageType}`}>{message}</div>}

        {counts && (
          <section className="panel summary">
            <h2>Upload summary</h2>
            <div className="summary-grid">
              <div><strong>{counts.sysmon}</strong><span>Sysmon records</span></div>
              <div><strong>{counts.zeek}</strong><span>Zeek records</span></div>
              <div><strong>{counts.normalized}</strong><span>Normalized events</span></div>
              <div><strong>{counts.correlations}</strong><span>Correlations</span></div>
              {counts.sysmon_skipped > 0 && (
                <div><strong>{counts.sysmon_skipped}</strong><span>Skipped Sysmon IDs</span></div>
              )}
            </div>
            {skippedIds && Object.keys(skippedIds).length > 0 && (
              <p className="hint">
                Skipped Sysmon event IDs:{" "}
                {Object.entries(skippedIds)
                  .map(([id, total]) => `${id} (${total})`)
                  .join(", ")}
              </p>
            )}
          </section>
        )}

        <section className="panel">
          <h2>3. Reconstructed process tree</h2>
          {tree?.warning && <p className="warning-text">{tree.warning}</p>}
          {tree?.process_tree ? (
            <div className="graph">
              <ReactFlow nodes={graph.nodes} edges={graph.edges} fitView>
                <Background />
                <Controls />
              </ReactFlow>
            </div>
          ) : (
            <p className="empty">Upload logs and query a network UID to view process lineage.</p>
          )}
          {tree?.correlation && (
            <p className="hint">
              Matched PID: {tree.correlation.matched_pid} ·{" "}
              {tree.correlation.match_method === "five_tuple_only"
                ? "matched by unique 5-tuple (endpoint and sensor clocks differ)"
                : `Time difference: ${tree.correlation.delta_seconds ?? "not available"} seconds`}
            </p>
          )}
          {tree?.network_connection && !tree.process_tree && (
            <p className="hint">
              Connection: {tree.network_connection.uid} ·{" "}
              {tree.network_connection.destination} · {tree.network_connection.protocol}
            </p>
          )}
        </section>

        <section className="panel">
          <h2>4. Normalized OCSF events ({eventsTotal || events.length})</h2>
          <button
            type="button"
            onClick={() => setShowJson((value) => !value)}
            disabled={!events.length}
            style={{ marginBottom: 12, marginRight: 8 }}
          >
            {showJson ? "Hide" : "Show"} OCSF JSON
          </button>
          <button
            type="button"
            onClick={downloadEvents}
            disabled={!events.length}
            data-testid="download-normalized-events"
            aria-label="Download currently loaded normalized events as a .json file"
            style={{ marginBottom: 12 }}
          >
            Download JSON
          </button>
          {showJson && (
            <pre
              style={{
                maxHeight: 400,
                overflow: "auto",
                padding: 12,
                background: "#111827",
                color: "#e5e7eb",
                borderRadius: 8,
                fontSize: 12,
                marginBottom: 12,
              }}
            >
              {JSON.stringify(events, null, 2)}
            </pre>
          )}
          {eventsTotal > events.length && (
            <p className="hint">
              Showing the first {events.length} of {eventsTotal} normalized
              events; the complete set is kept on the server for tree queries.
            </p>
          )}
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Class</th>
                  <th>Time</th>
                  <th>Process</th>
                  <th>PID</th>
                  <th>Network UID</th>
                  <th>Destination</th>
                  <th>OCSF Type UID</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event, index) => {
                  const process = getProcess(event);
                  const destination = event.dst_endpoint
                    ? `${event.dst_endpoint.ip ?? event.dst_endpoint.hostname ?? "—"}${event.dst_endpoint.port !== undefined ? `:${event.dst_endpoint.port}` : ""}`
                    : "—";
                  return (
                    <tr key={`${event.class_uid}-${event.time}-${index}`}>
                      <td>{event.class_name}</td>
                      <td>{displayTime(event.time)}</td>
                      <td>{process?.name ?? "—"}</td>
                      <td>{process?.pid ?? "—"}</td>
                      <td>
                        {event.connection_info?.uid ??
                          event.unmapped?.network_uid ??
                          "—"}
                      </td>
                      <td>{destination}</td>
                      <td>{event.type_uid}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {!events.length && (
            <p className="empty">Normalized events will appear here after upload.</p>
          )}
        </section>
      </main>
    </>
  );
}

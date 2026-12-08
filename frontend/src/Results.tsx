import { useMemo, useState } from "react";
import { bytes, number, timestamp } from "./format";
import { pivotFor, rowFilters, VIEW_LABELS } from "./filters";
import type { PublicConfig, QueryResponse, Row, View } from "./types";

export type Pivot = (overrides: Array<[string, string]>, view: View) => void;

const LABELS: Record<string, string> = {
  traffic_status: "Traffic status", original_action: "Original action", nat_status: "NAT status", trandisp: "Recorded NAT type",
  srcintf: "Source interface", dstintf: "Destination interface", transip: "Translated source IP", transport: "Translated source port",
  tranip: "Translated destination IP", tranport: "Translated destination port", log_count: "Log events", blocked_logs: "Blocked logs",
  first_seen: "First seen", last_seen: "Last seen", distinct_sources: "Distinct sources", distinct_destinations: "Distinct destinations",
  distinct_ports: "Distinct ports", dst_ports: "Destination ports", bytes_sent: "Bytes sent", bytes_received: "Bytes received",
  policy_name: "Policy name", policyname: "Policy name", policy_id: "Policy ID", policyid: "Policy ID", firewall: "Firewall", vd: "VDOM",
  srcip: "Source IP", dstip: "Destination IP", dstport: "Destination port", srcport: "Source port", _time: "Time",
  devname: "Firewall name", devid: "Firewall ID", proto: "Protocol", service: "Service", action: "Action", actions: "Actions",
  user: "User", users: "Users", sessionid: "Session ID", sentbyte: "Bytes sent", rcvdbyte: "Bytes received",
};
const TIME_COLUMNS = new Set(["_time", "first_seen", "last_seen"]);
const BYTE_COLUMNS = new Set(["bytes_sent", "bytes_received", "sentbyte", "rcvdbyte"]);
type Clock = Pick<PublicConfig, "timezone" | "calendar">;

export function cell(key: string, value: unknown, clock: Clock): string {
  if (value === null || value === undefined || value === "" || value === "(missing)" || (Array.isArray(value) && !value.length)) return "N/A";
  if (TIME_COLUMNS.has(key) && /^\d+(\.\d+)?$/.test(String(value))) return timestamp(new Date(Number(value) * 1000), clock);
  if (BYTE_COLUMNS.has(key) && /^\d+(\.\d+)?$/.test(String(value))) return bytes(Number(value));
  return Array.isArray(value) ? value.map(String).join(", ") : typeof value === "object" ? JSON.stringify(value) : String(value);
}

function sortKey(value: unknown): number | string | null {
  if (value === null || value === undefined || value === "" || value === "(missing)") return null;
  if (Array.isArray(value)) return value.map(String).join(", ");
  const text = String(value);
  return /^-?\d+(\.\d+)?$/.test(text) ? Number(text) : text.toLowerCase();
}

const weight = (row: Row) => { const count = Number(row.log_count); return Number.isFinite(count) && count > 0 ? count : 1; };

/** Spreadsheet-safe CSV: values are quoted and formula prefixes neutralised. */
export function toCsv(columns: string[], rows: Row[], clock: Clock): string {
  const quote = (text: string) => `"${(/^[=+\-@\t\r]/.test(text) ? "'" + text : text).replace(/"/g, '""')}"`;
  const lines = [columns.map(column => quote(LABELS[column] ?? column)).join(",")];
  for (const row of rows) lines.push(columns.map(column => quote(cell(column, row[column], clock))).join(","));
  return "﻿" + lines.join("\r\n");
}

const TOP_GROUPS = [
  { column: "srcip", title: "Top sources" }, { column: "dstip", title: "Top destinations" },
  { column: "dstport", title: "Top destination ports" }, { column: "policy_id", title: "Top policies" },
];

function topValues(rows: Row[], column: string) {
  const totals = new Map<string, number>();
  for (const row of rows) {
    const pivot = pivotFor(column, row[column] ?? (column === "policy_id" ? row.policyid : undefined));
    if (pivot) totals.set(pivot.value, (totals.get(pivot.value) ?? 0) + weight(row));
  }
  return [...totals].sort((a, b) => b[1] - a[1]).slice(0, 5);
}

function PivotValue({ column, value, view, onPivot, disabled, clock }: { column: string; value: unknown; view: View; onPivot: Pivot; disabled: boolean; clock: Clock }) {
  const text = cell(column, value, clock);
  const pivot = pivotFor(column, value);
  if (!pivot) return <>{text}</>;
  return <button type="button" className="pivot" disabled={disabled} onClick={() => onPivot([[pivot.filter, pivot.value]], view)}
    aria-label={`Filter by ${pivot.label} ${pivot.value}`}>{text}</button>;
}

export function Results({ result, requested, onPivot, pending, config }: { result: QueryResponse; requested: View; onPivot: Pivot; pending: boolean; config: Clock }) {
  const [sort, setSort] = useState<{ column: string; descending: boolean } | null>(null);
  const shownView = result.view ?? "policies";
  const pivotView: View = shownView === "usage" ? "policies" : requested;
  const hasStatus = result.results.some(row => "traffic_status" in row);
  const columns = useMemo(() => [...new Set(result.results.flatMap(row => Object.keys(row)))]
    .filter(key => !(hasStatus && ["action", "actions"].includes(key))), [result.results, hasStatus]);
  const rows = useMemo(() => {
    if (!sort) return result.results;
    return [...result.results].sort((a, b) => {
      const left = sortKey(a[sort.column]), right = sortKey(b[sort.column]);
      if (left === right) return 0;
      if (left === null) return 1;
      if (right === null) return -1;
      const order = typeof left === "number" && typeof right === "number" ? left - right : String(left).localeCompare(String(right));
      return sort.descending ? -order : order;
    });
  }, [result.results, sort]);
  const stats = useMemo(() => {
    const shown = result.results.length;
    const counted = result.results.reduce((sum, row) => sum + weight(row), 0);
    const blocked = result.results.reduce((sum, row) => sum + (row.blocked_logs !== undefined ? Number(row.blocked_logs) || 0
      : String(row.traffic_status ?? "").startsWith("Blocked") ? weight(row) : 0), 0);
    const policies = new Set(result.results.map(row => row.policy_id ?? row.policyid).filter(value => value !== undefined && value !== "(missing)"));
    return [
      { label: shownView === "events" ? "Events shown" : "Rows shown", hint: result.capped ? "The row limit was reached; narrow the filters to see the rest." : "",
        value: result.total_rows != null && result.total_rows > shown ? `${number(shown)} of ${number(result.total_rows)}` : number(shown) },
      ...(result.total_logs != null ? [{ label: "Matching log events", value: number(result.total_logs), hint: "All matching log events, before the row limit." }] : []),
      ...(counted ? [{ label: "Blocked in shown rows", value: `${number(blocked)} (${Math.round(blocked / counted * 100)}%)`, hint: "Share of log events in the rows below.", warn: blocked > 0 }] : []),
      ...(policies.size ? [{ label: "Policies in shown rows", value: number(policies.size), hint: "" }] : []),
    ];
  }, [result, shownView]);
  const tops = useMemo(() => TOP_GROUPS.map(group => ({ ...group, values: topValues(result.results, group.column) }))
    .filter(group => group.values.length > 1 || (group.values.length === 1 && result.results.length > 1)), [result.results]);

  function download() {
    const url = URL.createObjectURL(new Blob([toCsv(columns, rows, config)], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url; link.download = `fortigate-${shownView}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return <section className="panel">
    <header className="panel-head">
      <div><h2>Observed traffic · {VIEW_LABELS[shownView]}</h2>
        <p className="muted">{number(result.row_count)} rows{result.capped ? " · row limit reached" : ""}{result.partial ? " · partial" : ""} · {result.elapsed_ms ?? "?"} ms SIEM time</p></div>
      {result.results.length > 0 && <button type="button" className="btn secondary" onClick={download}>Export CSV</button>}
    </header>
    <p className="muted small">{timestamp(new Date(result.earliest), config)} → {timestamp(new Date(result.latest), config)} · {config.timezone} (start inclusive, end exclusive)</p>
    {result.results.length > 0 && <div className="stats" aria-label="Result summary">
      {stats.map(stat => <div key={stat.label} className="stat" title={stat.hint || undefined}>
        <span className="stat-label">{stat.label}</span><span className={`stat-value${"warn" in stat && stat.warn ? " warn" : ""}`}>{stat.value}</span></div>)}
    </div>}
    {tops.length > 0 && <div className="tops" aria-label="Top values in shown rows">
      {tops.map(group => {
        const max = group.values[0]?.[1] || 1;
        return <section key={group.column} className="top">
          <h3>{group.title} <span className="muted">(shown rows, by log events)</span></h3>
          <ol>{group.values.map(([value, total]) => <li key={value}>
            <div className="top-line"><PivotValue column={group.column} value={value} view={pivotView} onPivot={onPivot} disabled={pending} clock={config} /><span className="muted num">{number(total)}</span></div>
            <div className="bar" aria-hidden><div style={{ width: `${Math.max(4, total / max * 100)}%` }} /></div>
          </li>)}</ol>
        </section>;
      })}
    </div>}
    <ul className="warnings">{result.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
    {result.results.length ? <>
      <p className="muted small">Select an underlined value to filter by it and search again. <b>Events</b> opens the log lines behind a summary row.</p>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="FortiGate traffic results">
        <table><caption className="sr-only">Observed FortiGate traffic</caption>
          <thead><tr>
            {shownView !== "events" && <th scope="col"><span className="sr-only">Row actions</span></th>}
            {columns.map(column => {
              const active = sort?.column === column;
              return <th key={column} scope="col" aria-sort={active ? (sort!.descending ? "descending" : "ascending") : "none"}>
                <button type="button" className="sort" onClick={() => setSort(active && !sort!.descending ? null : { column, descending: !active })}>
                  {LABELS[column] ?? column}{active ? (sort!.descending ? " ▾" : " ▴") : ""}</button></th>;
            })}
          </tr></thead>
          <tbody>{rows.map((row, index) => {
            const drill = rowFilters(row);
            return <tr key={index}>
              {shownView !== "events" && <td><button type="button" className="btn ghost small" disabled={pending || !drill.length}
                onClick={() => onPivot(drill, "events")} aria-label={`Show events for row ${index + 1}`}>Events</button></td>}
              {columns.map(column => <td key={column} dir="auto"><PivotValue column={column} value={row[column]} view={pivotView} onPivot={onPivot} disabled={pending} clock={config} /></td>)}
            </tr>;
          })}</tbody>
        </table>
      </div>
    </> : <p className="empty">No matching traffic logs in this interval. This does not prove that no traffic occurred.</p>}
  </section>;
}

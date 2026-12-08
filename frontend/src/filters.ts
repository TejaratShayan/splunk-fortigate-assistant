import type { QueryRequest, Row, View } from "./types";

/** Filters restorable from the URL, recent searches and pivots. The free-text question is never saved. */
export const FILTER_NAMES = ["source_ip", "destination_ip", "source_interface", "destination_interface", "nat",
  "translated_source_ip", "translated_destination_ip", "policy_id", "firewall", "port", "period", "view", "start", "end"] as const;
export const FLAG_NAMES = ["blocked_only", "exclude_sources"] as const;

export const VIEW_LABELS: Record<View, string> = {
  auto: "Let the assistant choose", policies: "Policy access summary", events: "Individual events",
  actions: "Actions by policy", timeline: "Hourly policy timeline", usage: "Policy usage (hit count)",
};
export const PERIOD_LABELS: Record<string, string> = { today: "Today", hour: "Last hour", day: "Last 24 hours", week: "Last 7 days", custom: "Custom range" };

export function validateFilters(saved: URLSearchParams): string {
  const scoped = ["source_ip", "destination_ip", "translated_source_ip", "translated_destination_ip", "policy_id",
    "source_interface", "destination_interface"].some(name => saved.get(name));
  if (!scoped) return "Enter a source or destination IP, a translated IP, an interface or a policy ID.";
  if (saved.get("period") === "custom") {
    const start = saved.get("start") ?? "", end = saved.get("end") ?? "";
    if (!start || !end || start >= end) return "Enter a custom start and end, with the end after the start.";
  }
  return "";
}

export function requestFromFilters(saved: URLSearchParams, question: string, toIso: (wall: string) => string | null): QueryRequest {
  const value = (name: string) => saved.get(name)?.trim() ?? "";
  const period = (value("period") || "today") as QueryRequest["period"];
  return {
    question: question.trim(),
    source_ip: value("source_ip") || null, destination_ip: value("destination_ip") || null,
    source_interface: value("source_interface"), destination_interface: value("destination_interface"),
    nat: (value("nat") || "any") as QueryRequest["nat"],
    translated_source_ip: value("translated_source_ip") || null, translated_destination_ip: value("translated_destination_ip") || null,
    policy_id: value("policy_id") ? Number(value("policy_id")) : null,
    firewall: value("firewall"), port: value("port") ? Number(value("port")) : null,
    period, view: (value("view") || "auto") as View,
    blocked_only: saved.get("blocked_only") === "1", exclude_sources: saved.get("exclude_sources") === "1",
    ...(period === "custom" ? { start: toIso(value("start")) ?? "", end: toIso(value("end")) ?? "" } : {}),
  };
}

export function filtersFromForm(data: FormData): URLSearchParams {
  const saved = new URLSearchParams();
  const custom = String(data.get("period") ?? "") === "custom";
  for (const name of FILTER_NAMES) {
    if ((name === "start" || name === "end") && !custom) continue;
    const value = String(data.get(name) ?? "").trim();
    if (value && !(name === "nat" && value === "any") && !(name === "view" && value === "auto")) saved.set(name, value);
  }
  for (const name of FLAG_NAMES) if (data.has(name)) saved.set(name, "1");
  return saved;
}

const PIVOTS: Record<string, { filter: string; label: string; numeric?: boolean }> = {
  srcip: { filter: "source_ip", label: "Source IP" }, dstip: { filter: "destination_ip", label: "Destination IP" },
  dstport: { filter: "port", label: "Destination port", numeric: true },
  policy_id: { filter: "policy_id", label: "Policy ID", numeric: true }, policyid: { filter: "policy_id", label: "Policy ID", numeric: true },
  firewall: { filter: "firewall", label: "Firewall" }, devname: { filter: "firewall", label: "Firewall" }, devid: { filter: "firewall", label: "Firewall" },
  srcintf: { filter: "source_interface", label: "Source interface" }, dstintf: { filter: "destination_interface", label: "Destination interface" },
  transip: { filter: "translated_source_ip", label: "Translated source IP" }, tranip: { filter: "translated_destination_ip", label: "Translated destination IP" },
};
const MISSING = new Set(["", "(missing)", "N/A", "unknown"]);

/** One observed value that can become a filter, or null for missing, multi-valued or invalid values. */
export function pivotFor(column: string, value: unknown): { filter: string; label: string; value: string } | null {
  const pivot = PIVOTS[column];
  if (!pivot || value === null || value === undefined || Array.isArray(value) || typeof value === "object") return null;
  const text = String(value).trim();
  if (MISSING.has(text)) return null;
  if (pivot.numeric && !/^\d{1,10}$/.test(text)) return null;
  if (pivot.filter === "firewall" && !/^[A-Za-z0-9_.:@-]{1,128}$/.test(text)) return null;
  if (pivot.filter.endsWith("interface") && !/^[A-Za-z0-9_.:/@ &-]{1,64}$/.test(text)) return null;
  return { filter: pivot.filter, label: pivot.label, value: text };
}

/** Filters that reproduce one summary row, used to open its individual events. */
export function rowFilters(row: Row): Array<[string, string]> {
  const seen = new Map<string, string>();
  for (const [column, value] of Object.entries(row)) {
    const pivot = pivotFor(column, value);
    if (pivot && !seen.has(pivot.filter)) seen.set(pivot.filter, pivot.value);
  }
  return [...seen];
}

export function withFilters(saved: URLSearchParams, overrides: Array<[string, string]>, view: View): URLSearchParams {
  const next = new URLSearchParams(saved);
  for (const [name, value] of overrides) next.set(name, value);
  if (view === "auto") next.delete("view"); else next.set("view", view);
  return next;
}

export function describeFilters(saved: URLSearchParams): string {
  const parts: string[] = [];
  const add = (name: string, label: string) => { if (saved.get(name)) parts.push(`${label}${saved.get(name)}`); };
  add("source_ip", "src "); add("destination_ip", "dst "); add("translated_source_ip", "NAT src "); add("translated_destination_ip", "NAT dst ");
  add("source_interface", "in "); add("destination_interface", "out "); add("policy_id", "policy "); add("port", "port "); add("firewall", "");
  if (saved.get("blocked_only")) parts.push("blocked");
  const view = saved.get("view") as View | null;
  if (view && view !== "auto") parts.push(VIEW_LABELS[view] ?? view);
  parts.push(PERIOD_LABELS[saved.get("period") ?? "today"] ?? "");
  return parts.filter(Boolean).join(" · ");
}

const RECENT_KEY = "fortigate-assistant:recent-filters";
const RECENT_MAX = 8;

export function readRecent(): string[] {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem(RECENT_KEY) ?? "[]");
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string").slice(0, RECENT_MAX) : [];
  } catch { return []; }
}

export function rememberRecent(saved: URLSearchParams): string[] {
  const entry = saved.toString();
  const next = [entry, ...readRecent().filter(item => item !== entry)].slice(0, RECENT_MAX);
  try { window.localStorage.setItem(RECENT_KEY, JSON.stringify(next)); } catch { /* history is optional */ }
  return next;
}

export function clearRecent(): void {
  try { window.localStorage.removeItem(RECENT_KEY); } catch { /* optional */ }
}

export const STARTERS: Array<{ label: string; question: string; view: View; blocked?: boolean }> = [
  { label: "Who accessed this server?", question: "Which sources accessed this destination, through which policies?", view: "policies" },
  { label: "Latest blocked attempts", question: "Show the latest blocked connections in this scope.", view: "events", blocked: true },
  { label: "How is this policy used?", question: "How much is this policy used: hit count, first and last hit, distinct sources, destinations and ports?", view: "usage" },
  { label: "Hourly trend", question: "Show the hourly traffic trend per policy.", view: "timeline" },
  { label: "Resets and timeouts", question: "How did sessions end: normal close, client or server reset, timeout or deny?", view: "actions" },
];

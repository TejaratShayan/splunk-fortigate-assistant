export type View = "auto" | "policies" | "events" | "actions" | "timeline" | "usage";
export type Period = "today" | "hour" | "day" | "week" | "custom";

export type QueryRequest = {
  question: string;
  source_ip: string | null; destination_ip: string | null;
  source_interface: string; destination_interface: string;
  nat: "any" | "snat" | "dnat" | "snat+dnat" | "noop";
  translated_source_ip: string | null; translated_destination_ip: string | null;
  policy_id: number | null; firewall: string; port: number | null;
  period: Period; start?: string; end?: string;
  blocked_only: boolean; exclude_sources: boolean; view: View;
};

export type Row = Record<string, unknown>;

export type QueryResponse = {
  status: "completed" | "rejected" | "unavailable"; message: string;
  view: Exclude<View, "auto"> | null;
  arena: { mode: "llm" | "manual"; writer_model: string | null; reviewer_model: string | null;
    candidates: Array<{ view: Exclude<View, "auto">; reason: string }>; selected: number | null; reason: string };
  earliest: string; latest: string; timezone: string; spl: string | null;
  results: Row[]; row_count: number; total_rows: number | null; total_logs: number | null;
  capped: boolean; partial: boolean; warnings: string[]; elapsed_ms: number | null;
};

export type PublicConfig = {
  mode: "demo" | "splunk"; llm: boolean; timezone: string; calendar: "gregory" | "persian";
  max_rows: number; max_days: number; rate_limit: number;
  exclusion: { available: boolean; label: string };
};

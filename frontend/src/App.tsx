import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, getConfig, runQuery } from "./api";
import { clearRecent, describeFilters, filtersFromForm, PERIOD_LABELS, readRecent, rememberRecent, requestFromFilters,
  STARTERS, validateFilters, VIEW_LABELS, withFilters } from "./filters";
import { wallTimeToIso } from "./format";
import { Results } from "./Results";
import type { PublicConfig, QueryResponse, View } from "./types";

const FALLBACK: PublicConfig = { mode: "demo", llm: false, timezone: "UTC", calendar: "gregory", max_rows: 200, max_days: 30,
  rate_limit: 15, exclusion: { available: false, label: "" } };

export function App() {
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [configError, setConfigError] = useState("");
  // `initial` seeds the uncontrolled form; replacing it with a new formKey restores a pivot or a recent search.
  const [initial, setInitial] = useState(() => new URLSearchParams(window.location.search));
  const [formKey, setFormKey] = useState(0);
  const [period, setPeriod] = useState(initial.get("period") ?? "today");
  const [result, setResult] = useState<QueryResponse | null>(null);
  const [requested, setRequested] = useState<View>("auto");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [recent, setRecent] = useState<string[]>([]);
  const busy = useRef(false);
  const form = useRef<HTMLFormElement>(null);
  const status = useRef<HTMLDivElement>(null);
  const settings = config ?? FALLBACK;

  useEffect(() => {
    setRecent(readRecent());
    getConfig().then(setConfig).catch(caught => { setConfigError(caught instanceof Error ? caught.message : "Configuration unavailable."); setConfig(FALLBACK); });
  }, []);

  function clearResults() { setResult(null); setError(""); setCopied(false); }

  function restore(saved: URLSearchParams) {
    setInitial(saved); setFormKey(key => key + 1); setPeriod(saved.get("period") ?? "today");
  }

  async function run(saved: URLSearchParams, question: string) {
    if (busy.current) return;
    const invalid = validateFilters(saved);
    if (invalid) { setError(invalid); return; }
    const body = requestFromFilters(saved, question, wall => wallTimeToIso(wall, settings.timezone));
    window.history.replaceState(null, "", `?${saved}`);
    setRecent(rememberRecent(saved));
    busy.current = true; setPending(true); setError(""); setResult(null); setCopied(false); setRequested(body.view);
    try { setResult(await runQuery(body)); status.current?.focus(); }
    catch (caught) {
      setError(caught instanceof ApiError && caught.status === 429 ? `Too many searches. ${caught.message}`
        : caught instanceof Error ? caught.message : "The search could not be completed.");
    } finally { busy.current = false; setPending(false); }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    void run(filtersFromForm(data), String(data.get("question") ?? ""));
  }

  /** Narrows the last search with observed values and runs it again; the question is left out on purpose. */
  function pivot(overrides: Array<[string, string]>, view: View) {
    if (!form.current || busy.current) return;
    const next = withFilters(filtersFromForm(new FormData(form.current)), overrides, view);
    restore(next);
    void run(next, "");
  }

  function applyStarter(starter: (typeof STARTERS)[number]) {
    const elements = form.current?.elements;
    if (!elements) return;
    (elements.namedItem("question") as HTMLTextAreaElement).value = starter.question;
    (elements.namedItem("view") as HTMLSelectElement).value = starter.view;
    if (starter.blocked) (elements.namedItem("blocked_only") as HTMLInputElement).checked = true;
    clearResults();
    (elements.namedItem("question") as HTMLTextAreaElement).focus();
  }

  const value = (name: string) => initial.get(name) ?? "";
  return <div className="shell">
    <header className="top-bar">
      <div className="brand"><span className="logo" aria-hidden>⛨</span><div><h1>FortiGate Assistant</h1>
        <p className="muted">Find FortiGate policies and observed access in Splunk, with fixed read-only searches</p></div></div>
      <div className="badges">
        {config?.mode === "demo" && <span className="badge warn" title="Synthetic data, not a real network">Demo data</span>}
        <span className="badge">{config?.llm ? "LLM review on" : "Manual view choice"}</span>
        <span className="badge">{settings.timezone}</span>
      </div>
    </header>
    {configError && <p className="alert" role="alert">{configError}</p>}
    <main>
      <section className="panel">
        <header className="panel-head"><div><h2>Find policies and access</h2>
          <p className="muted">Read-only FortiGate traffic · {settings.timezone} · up to {settings.max_days} days · {settings.max_rows} rows</p></div></header>
        <form key={formKey} ref={form} onSubmit={submit} onChange={clearResults}>
          <fieldset disabled={pending}>
            <label className="field wide"><span>Question {config?.llm ? "" : "(optional, kept as a note)"}</span>
              <textarea name="question" dir="auto" maxLength={1200} rows={2} placeholder="Which policies allowed access to this server today?" /></label>
            <div className="starters" role="group" aria-label="Example questions"><span className="muted small">Try:</span>
              {STARTERS.map(starter => <button key={starter.label} type="button" className="chip" onClick={() => applyStarter(starter)}>{starter.label}</button>)}
            </div>
            <div className="grid">
              <label className="field"><span>Source IP</span><input name="source_ip" dir="ltr" defaultValue={value("source_ip")} placeholder="Any source" autoComplete="off" /></label>
              <label className="field"><span>Destination IP</span><input name="destination_ip" dir="ltr" defaultValue={value("destination_ip")} placeholder="Any destination" autoComplete="off" /></label>
              <label className="field"><span>Policy ID</span><input name="policy_id" type="number" min={0} max={4294967295} defaultValue={value("policy_id")} placeholder="Any policy" /></label>
              <label className="field"><span>Firewall name or serial</span><input name="firewall" maxLength={128} pattern="[A-Za-z0-9_.:@\-]*" defaultValue={value("firewall")} placeholder="Any firewall" /></label>
              <label className="field"><span>Destination port</span><input name="port" type="number" min={1} max={65535} defaultValue={value("port")} placeholder="Any port" /></label>
              <label className="field"><span>Time range</span><select name="period" value={period} onChange={event => setPeriod(event.target.value)}>
                {Object.entries(PERIOD_LABELS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
              <label className="field"><span>Report</span><select name="view" defaultValue={value("view") || "auto"}>
                {(Object.keys(VIEW_LABELS) as View[]).map(view => <option key={view} value={view}>{view === "auto" && !config?.llm ? "Default (policy summary)" : VIEW_LABELS[view]}</option>)}</select></label>
            </div>
            {period === "custom" && <div className="grid">
              <label className="field"><span>Start ({settings.timezone})</span><input name="start" type="datetime-local" defaultValue={value("start")} required /></label>
              <label className="field"><span>End ({settings.timezone}, exclusive)</span><input name="end" type="datetime-local" defaultValue={value("end")} required /></label>
            </div>}
            <details className="more" open={["source_interface", "destination_interface", "translated_source_ip", "translated_destination_ip", "nat"].some(name => initial.get(name))}>
              <summary>Interface and NAT filters</summary>
              <div className="grid">
                <label className="field"><span>Source interface</span><input name="source_interface" dir="ltr" maxLength={64} defaultValue={value("source_interface")} placeholder="Any, e.g. lan" /></label>
                <label className="field"><span>Destination interface</span><input name="destination_interface" dir="ltr" maxLength={64} defaultValue={value("destination_interface")} placeholder="Any, e.g. wan1" /></label>
                <label className="field"><span>NAT type</span><select name="nat" defaultValue={value("nat") || "any"}>
                  <option value="any">Any</option><option value="snat">Source NAT</option><option value="dnat">Destination NAT</option>
                  <option value="snat+dnat">Source and destination NAT</option><option value="noop">No translation</option></select></label>
                <label className="field"><span>Translated source IP</span><input name="translated_source_ip" dir="ltr" defaultValue={value("translated_source_ip")} placeholder="Any" /></label>
                <label className="field"><span>Translated destination IP</span><input name="translated_destination_ip" dir="ltr" defaultValue={value("translated_destination_ip")} placeholder="Any" /></label>
              </div>
            </details>
            <div className="row">
              <label className="check"><input name="blocked_only" type="checkbox" defaultChecked={initial.get("blocked_only") === "1"} />Blocked actions only</label>
              {settings.exclusion.available && <label className="check"><input name="exclude_sources" type="checkbox" defaultChecked={initial.get("exclude_sources") === "1"} />{settings.exclusion.label}</label>}
              <span className="spacer" />
              <button type="submit" className="btn primary">{pending ? "Searching…" : "Search"}</button>
            </div>
          </fieldset>
        </form>
        {recent.length > 0 && <div className="recent">
          <div className="row"><h3 className="muted small">Recent searches in this browser (filters only)</h3><span className="spacer" />
            <button type="button" className="btn ghost small" onClick={() => { clearRecent(); setRecent([]); }}>Clear recent</button></div>
          <ul>{recent.map(entry => <li key={entry}><button type="button" className="chip" disabled={pending}
            onClick={() => { clearResults(); restore(new URLSearchParams(entry)); }}>{describeFilters(new URLSearchParams(entry))}</button></li>)}</ul>
        </div>}
      </section>
      <div ref={status} tabIndex={-1} className="sr-only" aria-live="polite">{pending ? "Searching" : result ? `Search finished: ${result.status}` : ""}</div>
      {pending && <p className="loading" role="status"><span className="spinner" aria-hidden />{config?.llm ? "Choosing a report, reviewing it with an independent model, then reading the SIEM…" : "Reading the SIEM…"}</p>}
      {error && <p className="alert" role="alert">{error}</p>}
      {!result && !pending && !error && <p className="empty">Enter an IP, interface or policy ID to inspect observed traffic. Nothing has been searched yet.</p>}
      {result && <>
        {result.status !== "completed" ? <p className="alert" role="alert">{result.message}</p>
          : <Results result={result} requested={requested} onPivot={pivot} pending={pending} config={settings} />}
        {result.spl && <section className="panel">
          <header className="panel-head"><div><h2>Search SPL</h2><p className="muted">Time bounds are sent separately: {result.earliest} → {result.latest} (UTC)</p></div>
            <button type="button" className="btn secondary" onClick={async () => { try { await navigator.clipboard.writeText(result.spl!); setCopied(true); } catch { setError("Copy failed; select the text instead."); } }}>{copied ? "Copied" : "Copy SPL"}</button></header>
          <pre dir="ltr">{result.spl}</pre></section>}
        <section className="panel"><details open={result.status !== "completed"}>
          <summary><b>{result.arena.mode === "llm" ? "Model review" : "Report choice"}</b> <span className="muted small">{result.arena.mode === "llm" ? `writer ${result.arena.writer_model} · reviewer ${result.arena.reviewer_model}` : "no model configured"}</span></summary>
          <ol className="candidates">{result.arena.candidates.map((candidate, index) => <li key={index}><b>{VIEW_LABELS[candidate.view]}{result.arena.selected === index ? " · selected" : ""}</b><p className="muted" dir="auto">{candidate.reason}</p></li>)}</ol>
          {result.arena.reason && <p dir="auto">{result.arena.reason}</p>}
          <p className="muted small">Model reasoning is advisory. Only SIEM rows are evidence. Models choose a report name; SPL always comes from fixed templates.</p>
        </details></section>
      </>}
      <section className="panel"><details><summary><b>How to read the results</b></summary><div className="guide">
        <p>Destination IP finds access to a server; Source IP finds traffic from it. Providing both matches that exact pair. An interface or policy ID alone also works. All filters must match.</p>
        <p><b>Policy usage</b> counts log events per policy with first and last hit, blocked logs and distinct sources, destinations and ports. Few distinct ports on a broad policy can mean it is wider than needed; check its configuration before changing it. A policy missing from the results had no matching logs in this scope, which does not prove it is unused.</p>
        <p><b>Traffic status</b> uses FortiGate's original action (close, client/server reset, timeout, deny). A reset is not a block, and allowed traffic does not prove a successful login.</p>
        <p>Top values and the blocked share are computed from the rows shown. Export CSV saves the rows shown in their current order. Results are bounded to {settings.max_rows} rows; the total is shown when known. Each search counts toward a limit of {settings.rate_limit} per 10 minutes.</p>
      </div></details></section>
    </main>
    <footer className="foot muted small">Read-only · open source · <a href="https://github.com/TejaratShayan/splunk-fortigate-assistant">GitHub</a></footer>
  </div>;
}

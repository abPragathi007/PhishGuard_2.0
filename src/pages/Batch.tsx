import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  HelpCircle,
  Search,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import ResultCard from "../components/ResultCard";
import { ApiError, scanBatch } from "../services/api";
import type { BatchScanItem, ScanResponse, Verdict } from "../types/scan";

const SAMPLE_BATCH = [
  "https://github.com/settings/security",
  "https://docs.python.org/3/library/urllib.parse.html",
  "https://paypal.com.verify-account.example-login.net/update",
  "http://accounts.google.com@192.168.10.55:8080/signin",
  "https://microsoft-support-billing-help.example.org/confirm",
  "https://en.wikipedia.org/wiki/Phishing",
  "https://xn--pypal-2qa.com/login/verify",
  "https://portal.example.edu/student/account?id=4412",
].join("\n");

type FilterMode = "all" | Verdict | "error";

export default function Batch() {
  const [rawInput, setRawInput] = useState("");
  const [items, setItems] = useState<BatchScanItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterMode>("all");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<ScanResponse | null>(null);
  const [copiedDefanged, setCopiedDefanged] = useState(false);

  async function handleRun(inputOverride?: string) {
    const source = inputOverride ?? rawInput;
    const urls = source
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    if (urls.length === 0) {
      setError("Paste at least one URL (one per line) to inspect.");
      return;
    }
    if (urls.length > 20) {
      setError("Batch inspection is capped at 20 URLs per run.");
      return;
    }

    setLoading(true);
    setError(null);
    setSelected(null);
    try {
      const res = await scanBatch(urls);
      setItems(res.results);
    } catch (e) {
      setError(
        e instanceof ApiError
          ? e.message
          : "Batch inspection failed. Please try again."
      );
    } finally {
      setLoading(false);
    }
  }

  function handleLoadSample() {
    setRawInput(SAMPLE_BATCH);
    void handleRun(SAMPLE_BATCH);
  }

  const counts = useMemo(() => {
    const c = { total: items.length, suspicious: 0, indeterminate: 0, legitimate: 0, error: 0 };
    for (const item of items) {
      if (item.error || !item.result) {
        c.error++;
      } else {
        c[item.result.verdict]++;
      }
    }
    return c;
  }, [items]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (filter === "error" && !item.error) return false;
      if (filter !== "all" && filter !== "error") {
        if (!item.result || item.result.verdict !== filter) return false;
      }
      if (q && !item.url.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [items, filter, search]);

  function exportCsv() {
    const headers = ["url", "verdict", "phishing_probability", "registered_domain", "signals", "defanged_url", "error"];
    const rows = items.map((item) => {
      if (!item.result) {
        return [item.url, "error", "", "", "", "", item.error ?? "Invalid URL"];
      }
      const r = item.result;
      const dom = r.parts.suffix ? `${r.parts.domain}.${r.parts.suffix}` : r.parts.domain;
      return [
        r.normalized_url,
        r.verdict,
        r.phishing_probability.toString(),
        dom,
        r.signals.map((s) => s.id).join("; "),
        r.defanged_url,
        "",
      ];
    });
    const csv = [headers, ...rows]
      .map((row) =>
        row.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(",")
      )
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "phishguard-batch-report.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  async function copyAllDefanged() {
    const lines = items
      .filter((i) => i.result)
      .map(
        (i) =>
          `[${i.result!.verdict.toUpperCase()} ${Math.round(i.result!.phishing_probability * 100)}%] ${i.result!.defanged_url}`
      )
      .join("\n");
    if (!lines) return;
    try {
      await navigator.clipboard.writeText(lines);
      setCopiedDefanged(true);
      setTimeout(() => setCopiedDefanged(false), 1800);
    } catch {
      /* ignore */
    }
  }

  return (
    <div className="space-y-8">
      <div className="space-y-2">
        <h1 className="text-3xl sm:text-4xl font-bold text-ink">
          Batch URL Triage
        </h1>
        <p className="text-muted max-w-2xl">
          Paste up to 20 links from an email, SMS log, or incident queue to rank risk and compare registered domains side by side.
        </p>
      </div>

      <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="batch-urls" className="text-sm font-semibold text-ink">
            URLs to inspect (one per line, max 20)
          </label>
          <button
            type="button"
            disabled={loading}
            onClick={handleLoadSample}
            className="text-xs font-semibold text-brand underline hover:text-brand-hover"
          >
            Load sample 8-link queue
          </button>
        </div>

        <textarea
          id="batch-urls"
          rows={6}
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          placeholder={"https://example.com/login\nhttp://192.168.0.1/verify\nhttps://paypal.com.account-update.example.org"}
          spellCheck={false}
          className="w-full font-mono text-sm bg-canvas border border-border-strong rounded-lg p-4 text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none"
        />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs text-muted font-mono tabular-nums">
            {rawInput.split(/\r?\n/).filter((l) => l.trim()).length} / 20 URLs entered
          </span>
          <button
            type="button"
            disabled={loading}
            onClick={() => void handleRun()}
            className="bg-brand text-white font-medium text-sm rounded-lg px-5 py-2.5 hover:bg-brand-hover disabled:opacity-50"
          >
            {loading ? "Inspecting batch…" : "Run Batch Inspection"}
          </button>
        </div>

        {error && (
          <p role="alert" className="text-sm text-danger font-medium">
            {error}
          </p>
        )}
      </div>

      {items.length > 0 && (
        <div className="space-y-6">
          {/* Summary Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-muted">Total scanned</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
                {counts.total}
              </p>
            </div>
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-danger font-medium">Suspicious</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-danger mt-1">
                {counts.suspicious}
              </p>
            </div>
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-caution font-medium">Indeterminate</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-caution mt-1">
                {counts.indeterminate}
              </p>
            </div>
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-ok font-medium">Legitimate</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-ok mt-1">
                {counts.legitimate}
              </p>
            </div>
            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs text-muted">Invalid syntax</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-muted mt-1">
                {counts.error}
              </p>
            </div>
          </div>

          {/* Filter + Actions Toolbar */}
          <div className="bg-surface border border-border rounded-lg overflow-hidden">
            <div className="p-4 border-b border-border flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-subtle rounded-lg">
                {(
                  [
                    { id: "all", label: `All (${counts.total})` },
                    { id: "suspicious", label: `Suspicious (${counts.suspicious})` },
                    { id: "indeterminate", label: `Indeterminate (${counts.indeterminate})` },
                    { id: "legitimate", label: `Legitimate (${counts.legitimate})` },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setFilter(tab.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      filter === tab.id
                        ? "bg-surface text-ink shadow-xs"
                        : "text-muted hover:text-ink"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    size={14}
                    className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Filter URLs…"
                    aria-label="Filter batch results"
                    className="pl-8 pr-3 py-1.5 text-xs border border-border-strong rounded-md bg-canvas text-ink"
                  />
                </div>
                <button
                  type="button"
                  onClick={copyAllDefanged}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-border rounded-md bg-subtle hover:border-border-strong text-ink whitespace-nowrap"
                >
                  {copiedDefanged ? (
                    <>
                      <Check size={13} className="text-ok" aria-hidden="true" />
                      Copied defanged
                    </>
                  ) : (
                    <>
                      <Copy size={13} aria-hidden="true" />
                      Copy defanged
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={exportCsv}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-border rounded-md bg-surface hover:bg-subtle text-ink whitespace-nowrap"
                >
                  <Download size={13} aria-hidden="true" />
                  Export CSV
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-border bg-subtle/60 text-xs text-muted">
                    <th className="py-3 px-4 font-semibold">URL</th>
                    <th className="py-3 px-4 font-semibold">Registered Domain</th>
                    <th className="py-3 px-4 font-semibold">Verdict</th>
                    <th className="py-3 px-4 font-semibold text-right">Risk</th>
                    <th className="py-3 px-4 font-semibold text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {filtered.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 px-4 text-center text-muted">
                        No URLs match the current filter.
                      </td>
                    </tr>
                  ) : (
                    filtered.map((item, idx) => {
                      const r = item.result;
                      if (!r) {
                        return (
                          <tr key={`${item.url}-${idx}`} className="hover:bg-subtle/40">
                            <td className="py-3 px-4 font-mono text-xs break-all text-ink">
                              {item.url}
                            </td>
                            <td className="py-3 px-4 text-xs text-muted">—</td>
                            <td className="py-3 px-4 text-xs text-danger">
                              {item.error}
                            </td>
                            <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-muted">
                              —
                            </td>
                            <td className="py-3 px-4 text-right text-xs text-muted">
                              —
                            </td>
                          </tr>
                        );
                      }

                      const regDomain = r.parts.suffix
                        ? `${r.parts.domain}.${r.parts.suffix}`
                        : r.parts.domain;
                      const pct = Math.round(r.phishing_probability * 100);
                      const isSelected = selected?.normalized_url === r.normalized_url;

                      return (
                        <tr
                          key={`${r.normalized_url}-${idx}`}
                          className={`hover:bg-subtle/50 ${
                            isSelected ? "bg-subtle/70" : ""
                          }`}
                        >
                          <td className="py-3 px-4 font-mono text-xs text-ink max-w-xs truncate">
                            {r.url}
                          </td>
                          <td className="py-3 px-4 font-mono text-xs font-medium text-ink whitespace-nowrap">
                            {regDomain}
                          </td>
                          <td className="py-3 px-4 text-xs whitespace-nowrap">
                            {r.verdict === "suspicious" && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-danger">
                                <AlertTriangle size={13} aria-hidden="true" />
                                Suspicious
                              </span>
                            )}
                            {r.verdict === "indeterminate" && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-caution">
                                <HelpCircle size={13} aria-hidden="true" />
                                Indeterminate
                              </span>
                            )}
                            {r.verdict === "legitimate" && (
                              <span className="inline-flex items-center gap-1.5 font-medium text-ok">
                                <CheckCircle2 size={13} aria-hidden="true" />
                                Legitimate
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-xs font-medium text-ink">
                            {pct}%
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-3">
                              <button
                                type="button"
                                onClick={() => setSelected(r)}
                                className="text-xs font-medium text-ink underline hover:text-muted"
                              >
                                Details
                              </button>
                              <Link
                                to={`/?url=${encodeURIComponent(r.url)}`}
                                className="text-xs text-muted hover:text-ink"
                              >
                                Workbench
                              </Link>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {selected && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-ink">
                  Selected URL Breakdown
                </h2>
                <button
                  type="button"
                  onClick={() => setSelected(null)}
                  className="text-xs font-medium text-muted hover:text-ink"
                >
                  Close details
                </button>
              </div>
              <ResultCard result={selected} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

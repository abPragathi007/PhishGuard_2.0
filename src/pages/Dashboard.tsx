import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  HelpCircle,
  Play,
  Search,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { getBenchmark, getReports, scanBatch } from "../services/api";
import {
  appendLocalHistory,
  clearLocalHistory,
  defangSimple,
  extractDomainFromUrl,
  readLocalHistory,
  toLocalScanRecord,
  type LocalScanRecord,
} from "../services/historyStore";
import { supabase, supabaseConfigured } from "../services/supabase";
import type { BenchmarkMetrics, UrlReport, Verdict } from "../types/scan";

const STARTER_AUDIT_URLS = [
  "https://github.com/login",
  "https://accounts.google.com/signin/v2/identifier",
  "https://docs.python.org/3/library/urllib.parse.html",
  "https://paypal.com.verify-account-billing.example-auth.net/login",
  "http://accounts.google.com@192.168.42.18:8080/signin/verify",
  "https://xn--pypal-2qa.com/login/verify",
  "https://microsft-support-portal.xyz/account/confirm",
  "https://bit.ly/3xPhishVerifyAccount",
];

function mergeHistory(
  localHistory: LocalScanRecord[],
  cloudHistory: LocalScanRecord[]
): LocalScanRecord[] {
  const combined = [...cloudHistory, ...localHistory];
  const seen = new Set<string>();
  return combined
    .filter((record) => {
      const key =
        record.id ??
        `${record.url}-${record.created_at ?? ""}-${record.phishing_probability}-${record.verdict}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => {
      const aTime = a.created_at ? new Date(a.created_at).getTime() : 0;
      const bTime = b.created_at ? new Date(b.created_at).getTime() : 0;
      return bTime - aTime;
    });
}

export default function Dashboard() {
  const [history, setHistory] = useState<LocalScanRecord[]>([]);
  const [reports, setReports] = useState<UrlReport[]>([]);
  const [benchmark, setBenchmark] = useState<BenchmarkMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [verdictFilter, setVerdictFilter] = useState<"all" | Verdict>("all");
  const [search, setSearch] = useState("");
  const [activeTab, setActiveTab] = useState<"audit" | "reports">("audit");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    async function load() {
      setLoading(true);
      const local = readLocalHistory();
      setHistory(local);

      getReports()
        .then((res) => setReports(res.reports))
        .catch(() => setReports([]));

      getBenchmark()
        .then((res) => setBenchmark(res))
        .catch(() => setBenchmark(null));

      if (supabaseConfigured && supabase) {
        let session = (await supabase.auth.getSession()).data.session;
        if (!session) {
          const anon = await supabase.auth.signInAnonymously();
          session = anon.data.session;
        }
        if (session) {
          const { data } = await supabase
            .from("scans")
            .select(
              "id,user_id,url,normalized_url,verdict,phishing_probability,model_version,created_at"
            )
            .eq("user_id", session.user.id)
            .order("created_at", { ascending: false });

          if (data) {
            setHistory(mergeHistory(local, data as LocalScanRecord[]));
          }
        }
      }
      setLoading(false);
    }
    void load();
  }, []);

  async function handleRunStarterAudit() {
    setSeeding(true);
    try {
      const res = await scanBatch(STARTER_AUDIT_URLS);
      const records = res.results
        .filter((item) => item.result)
        .map((item) => toLocalScanRecord(item.result!));
      appendLocalHistory(records);
      setHistory(readLocalHistory());
    } finally {
      setSeeding(false);
    }
  }

  function handleClear() {
    clearLocalHistory();
    setHistory([]);
  }

  function exportCsv() {
    const headers = [
      "timestamp",
      "url",
      "registered_domain",
      "verdict",
      "phishing_probability",
      "model_version",
    ];
    const rows = history.map((r) => [
      r.created_at ?? "",
      r.normalized_url || r.url,
      r.registered_domain ?? extractDomainFromUrl(r.url),
      r.verdict,
      r.phishing_probability.toString(),
      r.model_version,
    ]);
    const csv = [headers, ...rows]
      .map((row) =>
        row.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(",")
      )
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "phishguard-dashboard-audit.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleCopy(url: string, key: string) {
    try {
      await navigator.clipboard.writeText(defangSimple(url));
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      /* ignore */
    }
  }

  const stats = useMemo(() => {
    const total = history.length;
    let suspicious = 0;
    let indeterminate = 0;
    let legitimate = 0;
    let riskSum = 0;

    const buckets = [
      { label: "0–20%", count: 0, tone: "bg-ok" },
      { label: "21–40%", count: 0, tone: "bg-ok/70" },
      { label: "41–60%", count: 0, tone: "bg-caution" },
      { label: "61–80%", count: 0, tone: "bg-danger/80" },
      { label: "81–100%", count: 0, tone: "bg-danger" },
    ];

    const domainMap = new Map<
      string,
      { domain: string; count: number; maxRisk: number; suspiciousCount: number }
    >();

    for (const item of history) {
      if (item.verdict === "suspicious") suspicious++;
      else if (item.verdict === "indeterminate") indeterminate++;
      else legitimate++;

      const pct = Math.round(item.phishing_probability * 100);
      riskSum += pct;

      if (pct <= 20) buckets[0].count++;
      else if (pct <= 40) buckets[1].count++;
      else if (pct <= 60) buckets[2].count++;
      else if (pct <= 80) buckets[3].count++;
      else buckets[4].count++;

      const dom =
        item.registered_domain || extractDomainFromUrl(item.normalized_url || item.url);
      const prev = domainMap.get(dom) ?? {
        domain: dom,
        count: 0,
        maxRisk: 0,
        suspiciousCount: 0,
      };
      prev.count++;
      prev.maxRisk = Math.max(prev.maxRisk, pct);
      if (item.verdict === "suspicious") prev.suspiciousCount++;
      domainMap.set(dom, prev);
    }

    const avgRisk = total > 0 ? Math.round((riskSum / total) * 10) / 10 : 0;
    const suspiciousRate =
      total > 0 ? Math.round((suspicious / total) * 1000) / 10 : 0;

    const topDomains = Array.from(domainMap.values())
      .sort((a, b) => b.maxRisk - a.maxRisk || b.count - a.count)
      .slice(0, 6);

    const maxBucket = Math.max(1, ...buckets.map((b) => b.count));

    return {
      total,
      suspicious,
      indeterminate,
      legitimate,
      avgRisk,
      suspiciousRate,
      buckets,
      maxBucket,
      topDomains,
    };
  }, [history]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return history.filter((item) => {
      if (verdictFilter !== "all" && item.verdict !== verdictFilter) return false;
      if (q && !item.url.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [history, verdictFilter, search]);

  return (
    <div className="space-y-8">
      {/* Header Row */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-3xl sm:text-4xl font-bold text-ink">
            Threat Analytics Dashboard
          </h1>
          <p className="text-sm sm:text-base text-muted max-w-2xl">
            Live overview of every URL you have inspected, risk distribution across scans, high-risk domains, and flagged verdicts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={seeding}
            onClick={() => void handleRunStarterAudit()}
            className="inline-flex items-center gap-1.5 bg-brand text-white text-xs font-medium rounded-md px-3.5 py-2 hover:bg-brand-hover disabled:opacity-50 whitespace-nowrap"
          >
            <Play size={13} aria-hidden="true" />
            {seeding ? "Running audit…" : "Run 8-Link Starter Audit"}
          </button>
          {history.length > 0 && (
            <>
              <button
                type="button"
                onClick={exportCsv}
                className="inline-flex items-center gap-1.5 border border-border bg-surface hover:bg-subtle text-ink text-xs font-medium rounded-md px-3 py-2 whitespace-nowrap"
              >
                <Download size={13} aria-hidden="true" />
                Export CSV
              </button>
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 border border-border bg-surface hover:bg-danger-bg hover:text-danger text-muted text-xs font-medium rounded-md px-3 py-2 whitespace-nowrap"
              >
                <Trash2 size={13} aria-hidden="true" />
                Clear local
              </button>
            </>
          )}
        </div>
      </div>

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-surface border border-border rounded-lg p-5">
          <p className="text-xs text-muted">Total URLs Inspected</p>
          <p className="text-3xl font-bold font-mono tabular-nums text-ink mt-1.5">
            {stats.total}
          </p>
          <p className="text-xs text-muted mt-1">
            {stats.legitimate} legitimate · {stats.indeterminate} mixed
          </p>
        </div>

        <div className="bg-surface border border-border rounded-lg p-5">
          <p className="text-xs text-danger font-medium">Suspicious Caught</p>
          <p className="text-3xl font-bold font-mono tabular-nums text-danger mt-1.5">
            {stats.suspicious}
          </p>
          <p className="text-xs text-muted mt-1 font-mono tabular-nums">
            {stats.suspiciousRate}% of inspected links
          </p>
        </div>

        <div className="bg-surface border border-border rounded-lg p-5">
          <p className="text-xs text-muted">Mean Risk Score</p>
          <p className="text-3xl font-bold font-mono tabular-nums text-brand mt-1.5">
            {stats.avgRisk}%
          </p>
          <p className="text-xs text-muted mt-1">
            Across recorded URL scans
          </p>
        </div>

        <div className="bg-surface border border-border rounded-lg p-5">
          <p className="text-xs text-ok font-medium">Benchmark Accuracy</p>
          <p className="text-3xl font-bold font-mono tabular-nums text-ok mt-1.5">
            {benchmark ? `${benchmark.accuracy.toFixed(1)}%` : "—"}
          </p>
          <p className="text-xs text-muted mt-1">
            {benchmark
              ? `Verified on ${benchmark.total}-URL suite`
              : "Loading benchmark…"}
          </p>
        </div>
      </div>

      {!loading && stats.total === 0 ? (
        <div className="bg-surface border border-border rounded-lg p-10 text-center space-y-4">
          <h2 className="text-xl font-semibold text-ink">
            No scan telemetry recorded yet
          </h2>
          <p className="text-sm text-muted max-w-lg mx-auto">
            Inspect links in the Scanner or Batch Check, or run the 8-link starter audit to populate your risk histogram and domain breakdown immediately.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <button
              type="button"
              disabled={seeding}
              onClick={() => void handleRunStarterAudit()}
              className="bg-brand text-white text-sm font-medium rounded-md px-5 py-2.5 hover:bg-brand-hover disabled:opacity-50"
            >
              {seeding ? "Running audit…" : "Run 8-Link Starter Audit"}
            </button>
            <Link
              to="/"
              className="border border-border bg-surface hover:bg-subtle text-ink text-sm font-medium rounded-md px-5 py-2.5"
            >
              Go to Scanner
            </Link>
          </div>
        </div>
      ) : (
        <>
          {/* Visualizations Row */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            {/* Risk Distribution Histogram */}
            <div className="lg:col-span-7 bg-surface border border-border rounded-lg p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-ink">
                  Risk Score Distribution
                </h2>
                <p className="text-xs text-muted">
                  Number of scanned URLs grouped by estimated phishing probability
                </p>
              </div>

              <div
                className="grid grid-cols-5 gap-3 items-end h-44 pt-4 border-b border-border pb-3"
                aria-label="Risk distribution chart"
              >
                {stats.buckets.map((bucket) => {
                  const barHeight =
                    bucket.count === 0
                      ? 4
                      : Math.max(14, Math.round((bucket.count / stats.maxBucket) * 100));
                  return (
                    <div
                      key={bucket.label}
                      className="flex flex-col items-center justify-end h-full gap-2"
                    >
                      <span className="font-mono text-xs font-semibold text-ink tabular-nums">
                        {bucket.count}
                      </span>
                      <div className="w-full max-w-[52px] h-28 flex items-end bg-subtle rounded-t-md overflow-hidden">
                        <div
                          className={`w-full rounded-t-md transition-all ${bucket.tone}`}
                          style={{ height: `${barHeight}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="grid grid-cols-5 gap-3 text-center font-mono text-xs text-muted tabular-nums">
                {stats.buckets.map((b) => (
                  <span key={b.label}>{b.label}</span>
                ))}
              </div>

              {/* Proportional Verdict Split Bar */}
              <div className="space-y-2 pt-1">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                  <span>Verdict share</span>
                  <span className="font-mono tabular-nums">
                    {stats.legitimate} safe · {stats.indeterminate} mixed ·{" "}
                    {stats.suspicious} suspicious
                  </span>
                </div>
                <div className="h-2.5 rounded-full bg-subtle overflow-hidden flex">
                  {stats.total > 0 && (
                    <>
                      <div
                        className="bg-ok h-full"
                        style={{
                          width: `${(stats.legitimate / stats.total) * 100}%`,
                        }}
                      />
                      <div
                        className="bg-caution h-full"
                        style={{
                          width: `${(stats.indeterminate / stats.total) * 100}%`,
                        }}
                      />
                      <div
                        className="bg-danger h-full"
                        style={{
                          width: `${(stats.suspicious / stats.total) * 100}%`,
                        }}
                      />
                    </>
                  )}
                </div>
              </div>
            </div>

            {/* Highest-Risk Domains */}
            <div className="lg:col-span-5 bg-surface border border-border rounded-lg p-6 space-y-4">
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-ink">
                  Top Inspected Hosts
                </h2>
                <p className="text-xs text-muted">
                  Ranked by peak phishing risk observed per domain
                </p>
              </div>

              <div className="divide-y divide-border">
                {stats.topDomains.map((d) => (
                  <div
                    key={d.domain}
                    className="py-3 first:pt-0 last:pb-0 flex items-center justify-between gap-4"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-xs font-medium text-ink truncate">
                        {d.domain}
                      </p>
                      <p className="text-xs text-muted tabular-nums">
                        {d.count} scan{d.count === 1 ? "" : "s"}
                        {d.suspiciousCount > 0
                          ? ` · ${d.suspiciousCount} flagged`
                          : ""}
                      </p>
                    </div>
                    <span
                      className={`font-mono text-xs font-semibold tabular-nums shrink-0 ${
                        d.maxRisk >= 70
                          ? "text-danger"
                          : d.maxRisk <= 30
                            ? "text-ok"
                            : "text-caution"
                      }`}
                    >
                      {d.maxRisk}% max
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Searchable Audit Log & Reports */}
          <div className="bg-surface border border-border rounded-lg overflow-hidden">
            <div className="p-4 border-b border-border flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-1 p-1 bg-subtle rounded-lg">
                  <button
                    type="button"
                    onClick={() => setActiveTab("audit")}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      activeTab === "audit"
                        ? "bg-surface text-ink shadow-xs"
                        : "text-muted hover:text-ink"
                    }`}
                  >
                    Audit Log ({history.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab("reports")}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      activeTab === "reports"
                        ? "bg-surface text-ink shadow-xs"
                        : "text-muted hover:text-ink"
                    }`}
                  >
                    Flagged Reports ({reports.length})
                  </button>
                </div>

                {activeTab === "audit" && (
                  <div className="flex flex-wrap items-center gap-1 p-1 bg-subtle rounded-lg">
                    {(
                      ["all", "suspicious", "indeterminate", "legitimate"] as const
                    ).map((v) => (
                      <button
                        key={v}
                        type="button"
                        onClick={() => setVerdictFilter(v)}
                        className={`px-2.5 py-1.5 text-xs font-medium rounded-md capitalize transition-colors whitespace-nowrap ${
                          verdictFilter === v
                            ? "bg-surface text-ink shadow-xs"
                            : "text-muted hover:text-ink"
                        }`}
                      >
                        {v}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {activeTab === "audit" && (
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
                    placeholder="Filter audit log…"
                    aria-label="Filter dashboard audit log"
                    className="w-full sm:w-56 pl-8 pr-3 py-1.5 text-xs border border-border-strong rounded-md bg-canvas text-ink"
                  />
                </div>
              )}
            </div>

            {activeTab === "audit" ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-border bg-subtle/60 text-xs text-muted">
                      <th className="py-3 px-4 font-semibold">URL</th>
                      <th className="py-3 px-4 font-semibold">Verdict</th>
                      <th className="py-3 px-4 font-semibold text-right">Risk</th>
                      <th className="py-3 px-4 font-semibold text-right">
                        Actions
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {filtered.length === 0 ? (
                      <tr>
                        <td
                          colSpan={4}
                          className="py-8 px-4 text-center text-muted"
                        >
                          No scans match your filter.
                        </td>
                      </tr>
                    ) : (
                      filtered.slice(0, 30).map((record, idx) => {
                        const key =
                          record.id ??
                          `${record.created_at}-${record.url}-${idx}`;
                        return (
                          <tr key={key} className="hover:bg-subtle/40">
                            <td className="py-3 px-4 font-mono text-xs text-ink max-w-md truncate">
                              {record.url}
                            </td>
                            <td className="py-3 px-4 text-xs whitespace-nowrap">
                              {record.verdict === "suspicious" && (
                                <span className="inline-flex items-center gap-1.5 font-medium text-danger">
                                  <AlertTriangle size={13} aria-hidden="true" />
                                  Suspicious
                                </span>
                              )}
                              {record.verdict === "indeterminate" && (
                                <span className="inline-flex items-center gap-1.5 font-medium text-caution">
                                  <HelpCircle size={13} aria-hidden="true" />
                                  Indeterminate
                                </span>
                              )}
                              {record.verdict === "legitimate" && (
                                <span className="inline-flex items-center gap-1.5 font-medium text-ok">
                                  <CheckCircle2 size={13} aria-hidden="true" />
                                  Legitimate
                                </span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-right font-mono tabular-nums text-xs font-medium text-ink">
                              {Math.round(record.phishing_probability * 100)}%
                            </td>
                            <td className="py-3 px-4 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-2">
                                <button
                                  type="button"
                                  onClick={() => void handleCopy(record.url, key)}
                                  className="inline-flex items-center gap-1 px-2 py-1 text-xs border border-border rounded bg-surface hover:bg-subtle text-ink"
                                >
                                  {copiedKey === key ? (
                                    <>
                                      <Check
                                        size={12}
                                        className="text-ok"
                                        aria-hidden="true"
                                      />
                                      Copied
                                    </>
                                  ) : (
                                    <>
                                      <Copy size={12} aria-hidden="true" />
                                      Defang
                                    </>
                                  )}
                                </button>
                                <Link
                                  to={`/?url=${encodeURIComponent(record.url)}`}
                                  className="px-2 py-1 text-xs font-medium bg-brand-tint text-brand hover:bg-brand hover:text-white rounded transition-colors"
                                >
                                  Inspect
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
            ) : reports.length === 0 ? (
              <p className="p-8 text-center text-sm text-muted">
                No verdicts flagged yet. Use "Flag result" on any scan to log feedback.
              </p>
            ) : (
              <div className="divide-y divide-border">
                {reports.map((rep) => (
                  <div key={rep.id} className="p-4 sm:px-6 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                      <span className="font-semibold text-ink">
                        {rep.reason}
                      </span>
                      <time className="font-mono tabular-nums">
                        {new Date(rep.created_at).toLocaleString()}
                      </time>
                    </div>
                    <p className="font-mono text-xs text-ink break-all">
                      {defangSimple(rep.url)}
                    </p>
                    {rep.note && (
                      <p className="text-sm text-muted">{rep.note}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

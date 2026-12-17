import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  HelpCircle,
  Search,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { getReports } from "../services/api";
import {
  supabase,
  supabaseConfigured,
  type ScanRecord,
} from "../services/supabase";
import type { UrlReport, Verdict } from "../types/scan";

const LOCAL_HISTORY_KEY = "phishguard_scan_history";

function readLocalHistory(): ScanRecord[] {
  const raw = localStorage.getItem(LOCAL_HISTORY_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function mergeHistory(
  localHistory: ScanRecord[],
  cloudHistory: ScanRecord[]
): ScanRecord[] {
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

function defangSimple(raw: string): string {
  return raw
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

export default function History() {
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [reports, setReports] = useState<UrlReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [tab, setTab] = useState<"scans" | "reports">("scans");
  const [verdictFilter, setVerdictFilter] = useState<"all" | Verdict>("all");
  const [search, setSearch] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    async function loadAll() {
      setLoading(true);
      const localHistory = readLocalHistory();
      setHistory(localHistory);

      getReports()
        .then((res) => setReports(res.reports))
        .catch(() => setReports([]));

      if (supabaseConfigured && supabase) {
        let session = (await supabase.auth.getSession()).data.session;
        if (!session) {
          const anonymous = await supabase.auth.signInAnonymously();
          session = anonymous.data.session;
          if (!session) {
            setNotice(
              "History is stored locally. Enable Supabase anonymous sign-in to sync across sessions."
            );
          }
        }

        if (session) {
          const { data, error } = await supabase
            .from("scans")
            .select(
              "id,user_id,url,normalized_url,verdict,phishing_probability,model_version,created_at"
            )
            .eq("user_id", session.user.id)
            .order("created_at", { ascending: false });

          if (error) {
            setNotice(`Could not load Supabase history: ${error.message}`);
          } else if (data) {
            setHistory(mergeHistory(localHistory, data as ScanRecord[]));
          }
        }
      }
      setLoading(false);
    }
    void loadAll();
  }, []);

  const filteredHistory = useMemo(() => {
    const q = search.trim().toLowerCase();
    return history.filter((item) => {
      if (verdictFilter !== "all" && item.verdict !== verdictFilter) {
        return false;
      }
      if (q && !item.url.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [history, verdictFilter, search]);

  async function handleCopy(url: string, key: string) {
    try {
      await navigator.clipboard.writeText(defangSimple(url));
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      /* ignore */
    }
  }

  function handleClearLocal() {
    localStorage.removeItem(LOCAL_HISTORY_KEY);
    setHistory([]);
  }

  function exportJson() {
    const blob = new Blob([JSON.stringify(history, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "phishguard-history.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-3xl font-bold text-ink">Scan History & Reports</h1>
          <p className="text-sm text-muted">
            {supabaseConfigured
              ? "Synced with Supabase for this browser session. URLs are never rendered as live clickable links."
              : "Stored locally in this browser. Scanned URLs are displayed safely as plain text."}
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-subtle rounded-lg shrink-0 self-start">
          <button
            type="button"
            onClick={() => setTab("scans")}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === "scans"
                ? "bg-surface text-ink shadow-xs"
                : "text-muted hover:text-ink"
            }`}
          >
            Scan Log ({history.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("reports")}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === "reports"
                ? "bg-surface text-ink shadow-xs"
                : "text-muted hover:text-ink"
            }`}
          >
            Flagged Reports ({reports.length})
          </button>
        </div>
      </div>

      {notice && (
        <p
          role="status"
          className="bg-caution-bg border border-caution/30 rounded-lg px-4 py-3 text-sm text-caution"
        >
          {notice}
        </p>
      )}

      {tab === "scans" ? (
        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          <div className="p-4 border-b border-border flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-1 p-1 bg-subtle rounded-lg">
              {(["all", "suspicious", "indeterminate", "legitimate"] as const).map(
                (v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => setVerdictFilter(v)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize transition-colors whitespace-nowrap ${
                      verdictFilter === v
                        ? "bg-surface text-ink shadow-xs"
                        : "text-muted hover:text-ink"
                    }`}
                  >
                    {v}
                  </button>
                )
              )}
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
                  placeholder="Search history…"
                  aria-label="Search scan history"
                  className="pl-8 pr-3 py-1.5 text-xs border border-border-strong rounded-md bg-canvas text-ink"
                />
              </div>
              {history.length > 0 && (
                <>
                  <button
                    type="button"
                    onClick={exportJson}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-border rounded-md bg-surface hover:bg-subtle text-ink whitespace-nowrap"
                  >
                    <Download size={13} aria-hidden="true" />
                    Export JSON
                  </button>
                  <button
                    type="button"
                    onClick={handleClearLocal}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-border rounded-md bg-surface hover:bg-danger-bg hover:text-danger text-muted whitespace-nowrap"
                  >
                    <Trash2 size={13} aria-hidden="true" />
                    Clear local
                  </button>
                </>
              )}
            </div>
          </div>

          {loading ? (
            <p className="p-6 text-sm text-muted">Loading history…</p>
          ) : filteredHistory.length === 0 ? (
            <div className="p-8 text-center space-y-3">
              <p className="text-sm text-muted">
                {history.length === 0
                  ? "No scans recorded yet. Inspect a link to start building your audit trail."
                  : "No entries match your search or verdict filter."}
              </p>
              {history.length === 0 && (
                <Link
                  to="/"
                  className="inline-block bg-brand text-white text-xs font-medium rounded-md px-4 py-2 hover:bg-brand-hover"
                >
                  Open Scanner
                </Link>
              )}
            </div>
          ) : (
            <div className="divide-y divide-border">
              {filteredHistory.map((record, i) => {
                const key =
                  record.id ?? `${record.created_at}-${record.url}-${i}`;
                return (
                  <div
                    key={key}
                    className="p-4 sm:px-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-subtle/40"
                  >
                    <div className="space-y-1 min-w-0">
                      <p className="font-mono text-xs sm:text-sm text-ink break-all">
                        {record.url}
                      </p>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                        <span className="inline-flex items-center gap-1 font-medium">
                          {record.verdict === "suspicious" && (
                            <AlertTriangle
                              size={12}
                              className="text-danger"
                              aria-hidden="true"
                            />
                          )}
                          {record.verdict === "indeterminate" && (
                            <HelpCircle
                              size={12}
                              className="text-caution"
                              aria-hidden="true"
                            />
                          )}
                          {record.verdict === "legitimate" && (
                            <CheckCircle2
                              size={12}
                              className="text-ok"
                              aria-hidden="true"
                            />
                          )}
                          <span
                            className={`capitalize ${
                              record.verdict === "suspicious"
                                ? "text-danger"
                                : record.verdict === "indeterminate"
                                  ? "text-caution"
                                  : "text-ok"
                            }`}
                          >
                            {record.verdict}
                          </span>
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">
                          {Math.round(record.phishing_probability * 100)}% risk
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{record.model_version}</span>
                        {record.created_at && (
                          <>
                            <span aria-hidden="true">·</span>
                            <time className="tabular-nums">
                              {new Date(record.created_at).toLocaleString()}
                            </time>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handleCopy(record.url, key)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-border rounded-md bg-surface hover:bg-subtle text-ink whitespace-nowrap"
                      >
                        {copiedKey === key ? (
                          <>
                            <Check size={12} className="text-ok" aria-hidden="true" />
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
                        className="px-2.5 py-1.5 text-xs font-medium bg-brand-tint hover:bg-brand hover:text-white rounded-md text-brand transition-colors whitespace-nowrap"
                      >
                        Re-inspect
                      </Link>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          {reports.length === 0 ? (
            <div className="p-8 text-center text-sm text-muted">
              No verdicts have been flagged in this session yet. Use "Flag result" on any scan to log feedback.
            </div>
          ) : (
            <div className="divide-y divide-border">
              {reports.map((rep) => (
                <div key={rep.id} className="p-4 sm:px-6 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                    <span className="font-semibold text-ink">{rep.reason}</span>
                    <time className="font-mono tabular-nums">
                      {new Date(rep.created_at).toLocaleString()}
                    </time>
                  </div>
                  <p className="font-mono text-xs text-ink break-all">
                    {defangSimple(rep.url)}
                  </p>
                  {rep.note && <p className="text-sm text-muted">{rep.note}</p>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Flag,
  HelpCircle,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { submitReport } from "../services/api";
import type { ScanResponse, Verdict } from "../types/scan";
import UrlAnatomy from "./UrlAnatomy";

interface DecodedParam {
  key: string;
  value: string;
  embeddedUrl: string | null;
}

function safeDecode(raw: string): string {
  const spaced = raw.replace(/\+/g, " ");
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
}

function extractEmbeddedUrl(value: string): string | null {
  const directMatch = value.match(/https?:\/\/[^\s"'<>]+/i);
  if (directMatch) return directMatch[0];
  const trimmed = value.trim();
  if (/^www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+/i.test(trimmed)) {
    return `https://${trimmed}`;
  }
  return null;
}

function parseQueryParams(rawQuery: string): DecodedParam[] {
  const cleaned = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  if (!cleaned.trim()) return [];
  return cleaned
    .split("&")
    .filter(Boolean)
    .map((pair) => {
      const eq = pair.indexOf("=");
      const rawKey = eq >= 0 ? pair.slice(0, eq) : pair;
      const rawVal = eq >= 0 ? pair.slice(eq + 1) : "";
      const key = safeDecode(rawKey);
      const value = safeDecode(rawVal);
      return {
        key,
        value,
        embeddedUrl: extractEmbeddedUrl(value),
      };
    });
}

const VERDICT_META: Record<
  Verdict,
  {
    title: string;
    text: string;
    color: string;
    surface: string;
    Icon: typeof CheckCircle2;
  }
> = {
  legitimate: {
    title: "Looks legitimate",
    text: "The link's lexical structure resembles benign URLs. That is not proof the destination is safe.",
    color: "text-ok",
    surface: "bg-ok-bg border-ok/25",
    Icon: CheckCircle2,
  },
  suspicious: {
    title: "Looks suspicious",
    text: "Multiple structural signals resemble phishing links. Do not enter passwords or payment details.",
    color: "text-danger",
    surface: "bg-danger-bg border-danger/25",
    Icon: AlertTriangle,
  },
  indeterminate: {
    title: "Not enough to tell",
    text: "Signals are mixed. Verify the sender through an independent channel before visiting.",
    color: "text-caution",
    surface: "bg-caution-bg border-caution/25",
    Icon: HelpCircle,
  },
};

const SEVERITY_LABEL: Record<string, { text: string; cls: string }> = {
  warning: { text: "High concern", cls: "text-danger" },
  caution: { text: "Caution", cls: "text-caution" },
  info: { text: "Context", cls: "text-muted" },
};

const FEATURE_LABELS: Array<{
  key: keyof ScanResponse["features"];
  label: string;
}> = [
  { key: "url_length", label: "Total URL length" },
  { key: "hostname_length", label: "Hostname length" },
  { key: "path_length", label: "Path length" },
  { key: "query_length", label: "Query length" },
  { key: "num_subdomains", label: "Subdomain levels" },
  { key: "num_dots", label: "Dot count" },
  { key: "num_hyphens", label: "Hyphen count" },
  { key: "num_underscores", label: "Underscore count" },
  { key: "num_digits", label: "Digit count" },
  { key: "digit_ratio", label: "Digit ratio" },
  { key: "num_special_chars", label: "Special characters" },
  { key: "host_entropy", label: "Hostname entropy (bits)" },
  { key: "suspicious_keyword_count", label: "Matched keywords" },
  { key: "uses_https", label: "Uses HTTPS (1/0)" },
  { key: "has_ip_host", label: "IPv4 host (1/0)" },
  { key: "has_at_symbol", label: "@ symbol in netloc (1/0)" },
  { key: "has_port", label: "Explicit port (1/0)" },
];

export default function ResultCard({
  result,
  onInspectUrl,
}: {
  result: ScanResponse;
  onInspectUrl?: (url: string) => void;
}) {
  const [copied, setCopied] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [reportReason, setReportReason] = useState("Looks misclassified");
  const [reportNote, setReportNote] = useState("");
  const [reportSent, setReportSent] = useState(false);
  const [reportBusy, setReportBusy] = useState(false);

  const meta = VERDICT_META[result.verdict];
  const pct = Math.round(result.phishing_probability * 100);
  const maxAbsContribution = Math.max(
    1,
    ...result.contributions.map((c) => Math.abs(c.contribution))
  );
  const decodedParams = useMemo(
    () => parseQueryParams(result.parts.query),
    [result.parts.query]
  );
  const embeddedTargetsCount = decodedParams.filter(
    (p) => p.embeddedUrl
  ).length;

  async function handleCopyDefanged() {
    try {
      await navigator.clipboard.writeText(result.defanged_url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      /* clipboard blocked */
    }
  }

  async function handleSendReport(e: React.FormEvent) {
    e.preventDefault();
    setReportBusy(true);
    try {
      await submitReport({
        url: result.normalized_url,
        verdict: result.verdict,
        reason: reportReason,
        note: reportNote,
      });
      setReportSent(true);
      setReportNote("");
      setTimeout(() => {
        setReportOpen(false);
      }, 1400);
    } finally {
      setReportBusy(false);
    }
  }

  return (
    <section aria-live="polite" className="space-y-6">
      {/* Primary Verdict + Risk Meter */}
      <div className="bg-surface border border-border rounded-lg p-6 sm:p-8 space-y-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-6">
          <div className="flex items-start gap-4">
            <div className={`p-2.5 rounded-lg border ${meta.surface} shrink-0`}>
              <meta.Icon className={meta.color} size={28} aria-hidden="true" />
            </div>
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <span className={`font-semibold ${meta.color}`}>
                  {meta.title}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums font-medium text-ink">
                  {result.verdict_confidence.toFixed(1)}% confidence
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {pct}% phishing risk
                </span>
                <span aria-hidden="true">·</span>
                <span>Model {result.model_version}</span>
              </div>
              <h2 className="text-2xl sm:text-3xl font-bold text-ink">
                {meta.title}
              </h2>
              <p className="text-sm sm:text-base text-muted max-w-2xl">
                {meta.text}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyDefanged}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-border rounded-md bg-subtle hover:border-border-strong text-ink whitespace-nowrap"
            >
              {copied ? (
                <>
                  <Check size={14} className="text-ok" aria-hidden="true" />
                  Copied defanged URL
                </>
              ) : (
                <>
                  <Copy size={14} aria-hidden="true" />
                  Copy defanged URL
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => {
                setReportSent(false);
                setReportOpen((prev) => !prev);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-border rounded-md bg-surface hover:bg-subtle text-ink whitespace-nowrap"
            >
              <Flag size={14} aria-hidden="true" />
              Flag result
            </button>
          </div>
        </div>

        {/* Linear Calibration Bar */}
        <div className="space-y-2 pt-2">
          <div className="flex items-center justify-between text-xs text-muted font-mono tabular-nums">
            <span>0% (Legitimate)</span>
            <span>30% threshold</span>
            <span>70% threshold</span>
            <span>100% (Suspicious)</span>
          </div>
          <div
            className="relative h-3 rounded-full bg-subtle border border-border overflow-hidden"
            role="meter"
            aria-valuenow={pct}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label="Estimated phishing probability"
          >
            <div
              className="absolute inset-y-0 left-0 bg-ok/20"
              style={{ width: "30%" }}
            />
            <div
              className="absolute inset-y-0 left-[30%] bg-caution/20"
              style={{ width: "40%" }}
            />
            <div
              className="absolute inset-y-0 left-[70%] bg-danger/20"
              style={{ width: "30%" }}
            />
            <div
              className="absolute top-0 bottom-0 w-1.5 bg-brand rounded-xs"
              style={{ left: `calc(${Math.min(99, Math.max(1, pct))}% - 3px)` }}
            />
          </div>
          <p className="font-mono text-xs text-muted break-all">
            Defanged reference: {result.defanged_url}
          </p>
        </div>

        {reportOpen && (
          <form
            onSubmit={handleSendReport}
            className="border-t border-border pt-5 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm font-semibold text-ink">
                Flag this verdict for review
              </p>
              {reportSent && (
                <span className="text-xs font-medium text-ok">
                  Report logged locally for this session.
                </span>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <select
                value={reportReason}
                onChange={(e) => setReportReason(e.target.value)}
                aria-label="Report reason"
                className="border border-border-strong rounded-md px-3 py-2 text-sm bg-surface text-ink"
              >
                <option value="Confirmed phishing link">
                  Confirmed phishing link
                </option>
                <option value="Safe site flagged as suspicious">
                  Safe site flagged as suspicious
                </option>
                <option value="Looks misclassified">Looks misclassified</option>
              </select>
              <input
                type="text"
                value={reportNote}
                onChange={(e) => setReportNote(e.target.value)}
                placeholder="Optional context (e.g. received via SMS)"
                maxLength={400}
                className="sm:col-span-2 border border-border-strong rounded-md px-3 py-2 text-sm bg-surface text-ink"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setReportOpen(false)}
                className="px-3.5 py-1.5 text-xs font-medium text-muted hover:text-ink"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={reportBusy}
                className="px-4 py-1.5 text-xs font-medium bg-brand text-white rounded-md hover:bg-brand-hover disabled:opacity-50"
              >
                {reportBusy ? "Submitting…" : "Submit report"}
              </button>
            </div>
          </form>
        )}

        <div className="border-t border-border pt-6">
          <UrlAnatomy parts={result.parts} />
        </div>

        {decodedParams.length > 0 && (
          <div className="border-t border-border pt-5 space-y-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-sm font-semibold text-ink">
                Decoded Query Parameters
              </h3>
              <span className="text-xs text-muted tabular-nums">
                {decodedParams.length} parameter
                {decodedParams.length === 1 ? "" : "s"}
                {embeddedTargetsCount > 0
                  ? ` · ${embeddedTargetsCount} embedded redirect target`
                  : ""}
              </span>
            </div>

            <div className="border border-border rounded-md overflow-hidden divide-y divide-border bg-subtle/40">
              {decodedParams.map((param, idx) => (
                <div
                  key={`${param.key}-${idx}`}
                  className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0 flex-1 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-3">
                    <span className="font-mono font-semibold text-ink shrink-0">
                      {param.key}
                    </span>
                    <span className="font-mono text-muted break-all">
                      {param.value || "(empty)"}
                    </span>
                  </div>

                  {param.embeddedUrl && (
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-caution font-medium">
                        Embedded redirect
                      </span>
                      {onInspectUrl ? (
                        <button
                          type="button"
                          onClick={() => onInspectUrl(param.embeddedUrl!)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium bg-brand-tint hover:bg-brand hover:text-white text-brand rounded transition-colors whitespace-nowrap"
                        >
                          Inspect target
                          <ArrowUpRight size={12} aria-hidden="true" />
                        </button>
                      ) : (
                        <Link
                          to={`/?url=${encodeURIComponent(param.embeddedUrl)}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium bg-brand-tint hover:bg-brand hover:text-white text-brand rounded transition-colors whitespace-nowrap"
                        >
                          Inspect target
                          <ArrowUpRight size={12} aria-hidden="true" />
                        </Link>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Two-Column Detailed Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Observed Traits & Impersonation Checks */}
        <div className="lg:col-span-7 bg-surface border border-border rounded-lg p-6 space-y-5">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-lg font-semibold text-ink">
              Observed Link Traits
            </h3>
            <span className="text-xs text-muted tabular-nums">
              {result.signals.length} signals inspected
            </span>
          </div>

          <ul className="divide-y divide-border">
            {result.signals.map((s) => {
              const sev = SEVERITY_LABEL[s.severity] ?? SEVERITY_LABEL.info;
              return (
                <li key={s.id} className="py-3.5 first:pt-0 last:pb-0 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-medium text-sm text-ink">{s.label}</p>
                    <span className={`text-xs font-medium ${sev.cls}`}>
                      {sev.text}
                    </span>
                  </div>
                  <p className="text-sm text-muted leading-relaxed">
                    {s.detail}
                  </p>
                </li>
              );
            })}
          </ul>

          {result.matched_keywords.length > 0 && (
            <div className="border-t border-border pt-4 space-y-1.5">
              <p className="text-xs font-semibold text-ink">
                Matched sensitive terms
              </p>
              <p className="font-mono text-xs text-muted">
                {result.matched_keywords.join(" · ")}
              </p>
            </div>
          )}

          <p className="text-xs text-muted border-t border-border pt-4">
            {result.disclaimer}
          </p>
        </div>

        {/* Right: Log-Odds Waterfall + Lexical Telemetry Table */}
        <div className="lg:col-span-5 space-y-6">
          <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-base font-semibold text-ink">
                Score Contribution Breakdown
              </h3>
              <span className="font-mono text-xs text-muted tabular-nums">
                log-odds {result.log_odds_score.toFixed(2)}
              </span>
            </div>

            <div className="space-y-2.5">
              <div className="flex items-center justify-between text-xs text-muted">
                <span>Baseline intercept</span>
                <span className="font-mono tabular-nums">
                  {result.base_intercept.toFixed(2)}
                </span>
              </div>

              {result.contributions.map((item) => {
                const widthPct = Math.min(
                  100,
                  Math.round(
                    (Math.abs(item.contribution) / maxAbsContribution) * 100
                  )
                );
                const sign = item.contribution > 0 ? "+" : "";
                return (
                  <div key={item.id} className="space-y-1">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-ink truncate">{item.label}</span>
                      <span
                        className={`font-mono tabular-nums shrink-0 ${
                          item.impact === "increases_risk"
                            ? "text-danger"
                            : item.impact === "reduces_risk"
                              ? "text-ok"
                              : "text-muted"
                        }`}
                      >
                        {sign}
                        {item.contribution.toFixed(2)} ({item.value})
                      </span>
                    </div>
                    <div className="h-1.5 bg-subtle rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          item.impact === "increases_risk"
                            ? "bg-danger"
                            : item.impact === "reduces_risk"
                              ? "bg-ok"
                              : "bg-border-strong"
                        }`}
                        style={{
                          width: `${item.contribution === 0 ? 0 : Math.max(6, widthPct)}%`,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="bg-surface border border-border rounded-lg p-6 space-y-3">
            <h3 className="text-base font-semibold text-ink">
              Lexical Feature Telemetry
            </h3>
            <dl className="divide-y divide-border text-xs">
              {FEATURE_LABELS.map(({ key, label }) => (
                <div
                  key={key}
                  className="py-2 flex items-center justify-between gap-4"
                >
                  <dt className="text-muted">{label}</dt>
                  <dd className="font-mono font-medium text-ink tabular-nums">
                    {result.features[key]}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      </div>
    </section>
  );
}

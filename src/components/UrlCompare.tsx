import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  HelpCircle,
  Search,
} from "lucide-react";
import { useState } from "react";
import { ApiError, scanUrl } from "../services/api";
import { appendLocalHistory, toLocalScanRecord } from "../services/historyStore";
import type { ScanResponse, Verdict } from "../types/scan";

const PRESET_PAIR = {
  left: "https://www.paypal.com/signin",
  right: "https://paypa1-resolution-verify.com/signin/confirm",
};

function registeredDomainOf(scan: ScanResponse): string {
  return scan.parts.suffix
    ? `${scan.parts.domain}.${scan.parts.suffix}`
    : scan.parts.domain;
}

function VerdictInline({ verdict }: { verdict: Verdict }) {
  if (verdict === "suspicious") {
    return (
      <span className="inline-flex items-center gap-1.5 font-semibold text-danger">
        <AlertTriangle size={14} aria-hidden="true" />
        Suspicious
      </span>
    );
  }
  if (verdict === "indeterminate") {
    return (
      <span className="inline-flex items-center gap-1.5 font-semibold text-caution">
        <HelpCircle size={14} aria-hidden="true" />
        Indeterminate
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 font-semibold text-ok">
      <CheckCircle2 size={14} aria-hidden="true" />
      Legitimate
    </span>
  );
}

export default function UrlCompare({
  onInspectUrl,
}: {
  onInspectUrl?: (url: string) => void;
}) {
  const [leftUrl, setLeftUrl] = useState("");
  const [rightUrl, setRightUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pair, setPair] = useState<{
    left: ScanResponse;
    right: ScanResponse;
  } | null>(null);

  async function runCompare(aUrl: string, bUrl: string) {
    const a = aUrl.trim();
    const b = bUrl.trim();
    if (!a || !b) {
      setError("Enter both Link A and Link B to compare them side by side.");
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const [left, right] = await Promise.all([scanUrl(a), scanUrl(b)]);
      setPair({ left, right });
      appendLocalHistory([toLocalScanRecord(left), toLocalScanRecord(right)]);
    } catch (e) {
      setPair(null);
      setError(
        e instanceof ApiError
          ? e.message
          : "Could not compare those links. Check the URL syntax and try again."
      );
    } finally {
      setLoading(false);
    }
  }

  function handlePreset() {
    setLeftUrl(PRESET_PAIR.left);
    setRightUrl(PRESET_PAIR.right);
    void runCompare(PRESET_PAIR.left, PRESET_PAIR.right);
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    void runCompare(leftUrl, rightUrl);
  }

  const leftDomain = pair ? registeredDomainOf(pair.left) : "";
  const rightDomain = pair ? registeredDomainOf(pair.right) : "";
  const domainsMatch = pair ? leftDomain === rightDomain : false;
  const leftRisk = pair ? Math.round(pair.left.phishing_probability * 100) : 0;
  const rightRisk = pair ? Math.round(pair.right.phishing_probability * 100) : 0;
  const riskDelta = Math.abs(leftRisk - rightRisk);

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleSubmit}
        className="bg-surface border border-border rounded-lg p-5 sm:p-6 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-ink">
              Compare Two Links Side by Side
            </h2>
            <p className="text-xs text-muted mt-0.5">
              Place a trusted portal next to a suspect message link to spot domain spoofing and risk score differences.
            </p>
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={handlePreset}
            className="text-xs font-semibold text-brand underline hover:text-brand-hover whitespace-nowrap"
          >
            Load Lookalike Preset
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label
              htmlFor="compare-link-a"
              className="block text-xs font-semibold text-ink"
            >
              Link A (Baseline or Reference)
            </label>
            <div className="relative flex items-center">
              <Search
                size={15}
                className="absolute left-3 text-muted pointer-events-none"
                aria-hidden="true"
              />
              <input
                id="compare-link-a"
                type="text"
                value={leftUrl}
                onChange={(e) => setLeftUrl(e.target.value)}
                placeholder="https://www.paypal.com/signin"
                spellCheck={false}
                autoComplete="off"
                className="w-full pl-9 pr-3 py-2.5 text-sm font-mono bg-canvas border border-border-strong rounded-md text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="compare-link-b"
              className="block text-xs font-semibold text-ink"
            >
              Link B (Suspect or Candidate)
            </label>
            <div className="relative flex items-center">
              <Search
                size={15}
                className="absolute left-3 text-muted pointer-events-none"
                aria-hidden="true"
              />
              <input
                id="compare-link-b"
                type="text"
                value={rightUrl}
                onChange={(e) => setRightUrl(e.target.value)}
                placeholder="https://paypa1-resolution-verify.com/signin"
                spellCheck={false}
                autoComplete="off"
                className="w-full pl-9 pr-3 py-2.5 text-sm font-mono bg-canvas border border-border-strong rounded-md text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none"
              />
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <p className="text-xs text-muted">
            Both URLs are analyzed strictly as text strings in parallel.
          </p>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 bg-brand text-white text-sm font-medium rounded-md px-5 py-2.5 hover:bg-brand-hover disabled:opacity-50 whitespace-nowrap"
          >
            <ArrowLeftRight size={15} aria-hidden="true" />
            {loading ? "Comparing…" : "Compare Links"}
          </button>
        </div>

        {error && (
          <p role="alert" className="text-sm text-danger font-medium">
            {error}
          </p>
        )}
      </form>

      {pair && (
        <div className="space-y-5">
          {/* Domain Ownership & Risk Delta Callout */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div
              className={`border rounded-lg p-4 ${
                domainsMatch
                  ? "bg-ok-bg border-ok/25"
                  : "bg-danger-bg border-danger/25"
              }`}
            >
              <p
                className={`text-xs font-semibold ${
                  domainsMatch ? "text-ok" : "text-danger"
                }`}
              >
                {domainsMatch
                  ? "Registered Domains Match"
                  : "Registered Domain Mismatch Detected"}
              </p>
              <p className="text-sm text-ink mt-1">
                {domainsMatch ? (
                  <>
                    Both links terminate on{" "}
                    <span className="font-mono font-semibold">{leftDomain}</span>.
                  </>
                ) : (
                  <>
                    Link A belongs to{" "}
                    <span className="font-mono font-semibold">{leftDomain}</span>{" "}
                    while Link B belongs to{" "}
                    <span className="font-mono font-semibold">{rightDomain}</span>.
                  </>
                )}
              </p>
            </div>

            <div className="bg-surface border border-border rounded-lg p-4">
              <p className="text-xs font-semibold text-muted">
                Estimated Phishing Risk Spread
              </p>
              <p className="text-sm text-ink mt-1 font-mono tabular-nums">
                <span className="font-semibold">{riskDelta}% gap</span> ({leftRisk}%
                {" "}vs{" "}
                {rightRisk}%)
              </p>
            </div>
          </div>

          {/* Side-by-Side Comparison Matrix */}
          <div className="bg-surface border border-border rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-border bg-subtle/60 text-xs text-muted">
                    <th className="py-3 px-4 font-semibold w-44">Metric</th>
                    <th className="py-3 px-4 font-semibold">Link A</th>
                    <th className="py-3 px-4 font-semibold">Link B</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Normalized URL
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-ink break-all">
                      {pair.left.normalized_url}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-ink break-all">
                      {pair.right.normalized_url}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Verdict & Confidence
                    </td>
                    <td className="py-3 px-4 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <VerdictInline verdict={pair.left.verdict} />
                        <span className="font-mono text-muted tabular-nums">
                          · {pair.left.verdict_confidence.toFixed(1)}%
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <VerdictInline verdict={pair.right.verdict} />
                        <span className="font-mono text-muted tabular-nums">
                          · {pair.right.verdict_confidence.toFixed(1)}%
                        </span>
                      </div>
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Phishing Risk
                    </td>
                    <td className="py-3 px-4 font-mono text-sm font-semibold tabular-nums text-ink">
                      {leftRisk}%
                    </td>
                    <td className="py-3 px-4 font-mono text-sm font-semibold tabular-nums text-ink">
                      {rightRisk}%
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Registered Domain
                    </td>
                    <td className="py-3 px-4 font-mono text-xs font-semibold text-ink">
                      {leftDomain}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs font-semibold text-ink">
                      {rightDomain}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Transport & Subdomains
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-ink tabular-nums">
                      {pair.left.parts.scheme.toUpperCase()} ·{" "}
                      {pair.left.features.num_subdomains} subdomain(s)
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-ink tabular-nums">
                      {pair.right.parts.scheme.toUpperCase()} ·{" "}
                      {pair.right.features.num_subdomains} subdomain(s)
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Hostname Entropy
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-ink tabular-nums">
                      {pair.left.features.host_entropy} bits
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-ink tabular-nums">
                      {pair.right.features.host_entropy} bits
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Matched Keywords
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-muted">
                      {pair.left.matched_keywords.length > 0
                        ? pair.left.matched_keywords.join(" · ")
                        : "None"}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-muted">
                      {pair.right.matched_keywords.length > 0
                        ? pair.right.matched_keywords.join(" · ")
                        : "None"}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 text-xs font-medium text-muted">
                      Triggered Signals
                    </td>
                    <td className="py-3 px-4 text-xs text-ink tabular-nums">
                      {pair.left.signals.length} observed
                    </td>
                    <td className="py-3 px-4 text-xs text-ink tabular-nums">
                      {pair.right.signals.length} observed
                    </td>
                  </tr>
                  {onInspectUrl && (
                    <tr>
                      <td className="py-3 px-4 text-xs font-medium text-muted">
                        Full Breakdown
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => onInspectUrl(pair.left.url)}
                          className="text-xs font-semibold text-brand underline hover:text-brand-hover"
                        >
                          Open Link A in Scanner
                        </button>
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => onInspectUrl(pair.right.url)}
                          className="text-xs font-semibold text-brand underline hover:text-brand-hover"
                        >
                          Open Link B in Scanner
                        </button>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

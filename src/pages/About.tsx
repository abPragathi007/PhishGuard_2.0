import { RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { getBenchmark } from "../services/api";
import type { BenchmarkMetrics } from "../types/scan";

interface FeatureDoc {
  name: string;
  category: "Structure" | "Characters" | "Security";
  weightNote: string;
  description: string;
}

const FEATURE_DOCS: FeatureDoc[] = [
  {
    name: "brand_impersonation",
    category: "Security",
    weightNote: "+3.20 log-odds",
    description:
      "Flags major brand names placed in subdomains, hyphenated domain combos, or paths on an unrelated registered domain.",
  },
  {
    name: "homoglyph & typosquat",
    category: "Security",
    weightNote: "+4.20 log-odds",
    description:
      "Detects Punycode (xn--), digit-substitution lookalikes (e.g. paypa1, g00gle), and edit-distance 1–2 typosquats.",
  },
  {
    name: "has_ip_host",
    category: "Security",
    weightNote: "+3.10 log-odds",
    description:
      "Detects raw IPv4 addresses used instead of a domain name (e.g. http://192.168.1.1/login).",
  },
  {
    name: "has_at_symbol",
    category: "Security",
    weightNote: "+3.20 log-odds",
    description:
      "Flags '@' in the URL authority, where browsers discard everything before '@' and navigate to the host after it.",
  },
  {
    name: "uses_https",
    category: "Security",
    weightNote: "-0.65 if HTTPS / +1.05 if HTTP",
    description:
      "Checks whether transport encryption is specified. Plain HTTP is risky for login pages, though HTTPS alone never proves legitimacy.",
  },
  {
    name: "risky_tld",
    category: "Security",
    weightNote: "+1.45 log-odds",
    description:
      "Flags high-abuse top-level domains (.tk, .ml, .ga, .xyz, .top, .click, .icu, etc.) disproportionately used in disposable phishing kits.",
  },
  {
    name: "has_port",
    category: "Security",
    weightNote: "+1.40 log-odds",
    description:
      "Detects explicit ports (e.g. :8080 or :8443) rarely used by standard public websites.",
  },
  {
    name: "num_subdomains",
    category: "Structure",
    weightNote: "+0.75 per non-standard level",
    description:
      "Counts non-standard subdomain segments before the registered domain while recognizing benign prefixes like www or docs.",
  },
  {
    name: "suspicious_keyword_count",
    category: "Structure",
    weightNote: "+0.40 to +2.80 log-odds",
    description:
      "Counts account-action terms such as login, verify, billing, confirm, wallet, or suspend across unverified domains.",
  },
  {
    name: "num_hyphens",
    category: "Characters",
    weightNote: "+0.35 per extra hyphen",
    description:
      "Measures hyphen frequency; lookalike phishing domains frequently join brand names with action words via hyphens.",
  },
  {
    name: "url_length & host_entropy",
    category: "Characters",
    weightNote: "Telemetry + length penalty > 65 chars",
    description:
      "Measures total character length and hostname Shannon entropy to spot randomized or obfuscated destinations.",
  },
];

export default function About() {
  const [category, setCategory] = useState<
    "All" | "Structure" | "Characters" | "Security"
  >("All");
  const [benchmark, setBenchmark] = useState<BenchmarkMetrics | null>(null);
  const [benchLoading, setBenchLoading] = useState(false);

  async function loadBenchmark() {
    setBenchLoading(true);
    try {
      const data = await getBenchmark();
      setBenchmark(data);
    } catch {
      setBenchmark(null);
    } finally {
      setBenchLoading(false);
    }
  }

  useEffect(() => {
    void loadBenchmark();
  }, []);

  const visibleFeatures =
    category === "All"
      ? FEATURE_DOCS
      : FEATURE_DOCS.filter((f) => f.category === category);

  return (
    <div className="space-y-10 max-w-4xl">
      <div className="space-y-3">
        <h1 className="text-3xl sm:text-4xl font-bold text-ink">
          How PhishGuard Works
        </h1>
        <p className="text-base text-muted max-w-2xl leading-relaxed">
          PhishGuard analyzes only the text of a URL string. It never opens the link, performs DNS lookups, or fetches page HTML—protecting both your browser and the server from malicious redirects or SSRF exposure.
        </p>
      </div>

      {/* Live Reproducible Benchmark Validation */}
      <section className="bg-surface border border-border rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-ink">
              Live Benchmark Evaluation
            </h2>
            <p className="text-xs text-muted mt-0.5">
              Measured directly on our 100-URL labeled validation suite (50 legitimate, 50 diverse phishing vectors)
            </p>
          </div>
          <button
            type="button"
            disabled={benchLoading}
            onClick={() => void loadBenchmark()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-brand-tint text-brand border border-border rounded-md hover:bg-brand hover:text-white transition-colors disabled:opacity-50"
          >
            <RefreshCw size={13} aria-hidden="true" />
            {benchLoading ? "Evaluating…" : "Re-run 100-URL Check"}
          </button>
        </div>

        {benchmark ? (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-1">
            <div className="bg-subtle border border-border rounded-lg p-4">
              <p className="text-xs text-muted">Accuracy ({benchmark.total} URLs)</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-ok mt-1">
                {benchmark.accuracy.toFixed(1)}%
              </p>
            </div>
            <div className="bg-subtle border border-border rounded-lg p-4">
              <p className="text-xs text-muted">Precision</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
                {benchmark.precision.toFixed(1)}%
              </p>
            </div>
            <div className="bg-subtle border border-border rounded-lg p-4">
              <p className="text-xs text-muted">Recall</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
                {benchmark.recall.toFixed(1)}%
              </p>
            </div>
            <div className="bg-subtle border border-border rounded-lg p-4">
              <p className="text-xs text-muted">F1 Score</p>
              <p className="text-2xl font-bold font-mono tabular-nums text-brand mt-1">
                {benchmark.f1.toFixed(1)}%
              </p>
            </div>
          </div>
        ) : (
          <p className="text-xs text-muted">
            {benchLoading ? "Running benchmark…" : "Benchmark metrics unavailable."}
          </p>
        )}
      </section>

      {/* Decision Thresholds */}
      <section className="bg-surface border border-border rounded-lg p-6 space-y-4">
        <h2 className="text-lg font-semibold text-ink">
          Threshold Calibration
        </h2>
        <p className="text-sm text-muted">
          The <span className="font-mono text-ink">lexical-v2</span> model starts from an intercept of <span className="font-mono text-ink">-2.60</span>, sums calibrated feature weights into a log-odds score, and maps probability into three honest outcomes:
        </p>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
          <div className="bg-ok-bg border border-ok/25 rounded-lg p-4 space-y-1">
            <p className="font-mono text-xs font-semibold text-ok tabular-nums">
              0% – 30% phishing risk
            </p>
            <p className="text-sm font-semibold text-ink">Looks legitimate</p>
            <p className="text-xs text-muted">
              Few risky lexical traits observed. Still verify the sender if unexpected.
            </p>
          </div>
          <div className="bg-caution-bg border border-caution/25 rounded-lg p-4 space-y-1">
            <p className="font-mono text-xs font-semibold text-caution tabular-nums">
              31% – 69% phishing risk
            </p>
            <p className="text-sm font-semibold text-ink">Not enough to tell</p>
            <p className="text-xs text-muted">
              Mixed signals—for example, a shortened URL or plain HTTP site with login keywords.
            </p>
          </div>
          <div className="bg-danger-bg border border-danger/25 rounded-lg p-4 space-y-1">
            <p className="font-mono text-xs font-semibold text-danger tabular-nums">
              70% – 100% phishing risk
            </p>
            <p className="text-sm font-semibold text-ink">Looks suspicious</p>
            <p className="text-xs text-muted">
              Strong structural resemblance to phishing links such as typosquats, IP hosts, @ traps, or spoofed subdomains.
            </p>
          </div>
        </div>
      </section>

      {/* Interactive Feature Reference */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h2 className="text-lg font-semibold text-ink">
            Lexical Signals & Weights
          </h2>
          <div className="flex items-center gap-1 p-1 bg-subtle rounded-lg self-start">
            {(["All", "Security", "Structure", "Characters"] as const).map(
              (cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategory(cat)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    category === cat
                      ? "bg-surface text-ink shadow-xs"
                      : "text-muted hover:text-ink"
                  }`}
                >
                  {cat}
                </button>
              )
            )}
          </div>
        </div>

        <div className="bg-surface border border-border rounded-lg divide-y divide-border">
          {visibleFeatures.map((item) => (
            <div key={item.name} className="p-4 sm:px-6 space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs">
                  <span className="font-mono font-semibold text-ink">
                    {item.name}
                  </span>
                  <span aria-hidden="true" className="text-muted">·</span>
                  <span className="text-muted">{item.category}</span>
                </div>
                <span className="font-mono text-xs text-muted tabular-nums">
                  {item.weightNote}
                </span>
              </div>
              <p className="text-sm text-muted leading-relaxed">
                {item.description}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Honest Limitations */}
      <section className="bg-surface border border-border rounded-lg p-6 space-y-3">
        <h2 className="text-lg font-semibold text-ink">
          What URL-Only Inspection Cannot See
        </h2>
        <ul className="list-disc pl-5 space-y-2 text-sm text-muted leading-relaxed">
          <li>
            <strong className="text-ink">Compromised trusted sites:</strong> If an attacker hacks a legitimate website and hosts a phishing form there, the URL itself still looks clean.
          </li>
          <li>
            <strong className="text-ink">URL shorteners:</strong> Short links hide the true destination until followed, which PhishGuard intentionally refuses to do for safety.
          </li>
          <li>
            <strong className="text-ink">HTTPS certificates:</strong> Over 80% of modern phishing campaigns use valid HTTPS certificates; padlock icons only mean encryption, not trustworthiness.
          </li>
        </ul>
      </section>
    </div>
  );
}

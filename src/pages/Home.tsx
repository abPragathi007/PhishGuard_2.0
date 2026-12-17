import {
  ArrowLeftRight,
  ArrowRight,
  Search,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import ResultCard from "../components/ResultCard";
import UrlCompare from "../components/UrlCompare";
import UrlForm from "../components/UrlForm";
import UrlMutator from "../components/UrlMutator";
import { ApiError, getHealth, scanUrl } from "../services/api";
import {
  appendLocalHistory,
  toLocalScanRecord,
} from "../services/historyStore";
import { supabase, supabaseConfigured } from "../services/supabase";
import type { ScanResponse } from "../types/scan";

const SAMPLE_URLS = [
  {
    label: "Clean Portal",
    url: "https://github.com/login",
  },
  {
    label: "Subdomain Spoof",
    url: "https://paypal.com.verify-account-billing.example-auth.net/login",
  },
  {
    label: "IP + @ Trap",
    url: "http://accounts.google.com@192.168.42.18:8080/signin/verify",
  },
  {
    label: "Ambiguous Redirect",
    url: "https://mail-support-portal.example.org/account/update?next=https%3A%2F%2Fevil-login.xyz%2Fauth",
  },
];

export default function Home() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [mode, setMode] = useState<"single" | "compare">("single");
  const [inputValue, setInputValue] = useState("");
  const [originalUrl, setOriginalUrl] = useState("");
  const [result, setResult] = useState<ScanResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [modelReady, setModelReady] = useState<boolean | null>(null);
  const [showMutator, setShowMutator] = useState(false);

  useEffect(() => {
    getHealth()
      .then((h) => setModelReady(h.model_loaded))
      .catch(() => setModelReady(false));
  }, []);

  async function runScan(urlToScan: string, isMutation = false) {
    const trimmed = urlToScan.trim();
    if (!trimmed) return;
    setMode("single");
    setInputValue(trimmed);
    if (!isMutation) {
      setOriginalUrl(trimmed);
    }
    setLoading(true);
    setError(null);
    try {
      const scan = await scanUrl(trimmed);
      setResult(scan);

      const record = toLocalScanRecord(scan);
      appendLocalHistory([record]);

      if (supabaseConfigured && supabase) {
        let session = (await supabase.auth.getSession()).data.session;
        if (!session) {
          const anonymous = await supabase.auth.signInAnonymously();
          session = anonymous.data.session;
        }
        if (session) {
          const { error: insertError } = await supabase.from("scans").insert({
            user_id: session.user.id,
            url: record.url,
            normalized_url: record.normalized_url,
            verdict: record.verdict,
            phishing_probability: record.phishing_probability,
            model_version: record.model_version,
          });
          if (insertError) {
            console.error(
              "Could not save scan to Supabase:",
              insertError.message
            );
          }
        }
      }
    } catch (e) {
      setResult(null);
      setError(
        e instanceof ApiError
          ? e.message
          : "Something went wrong. Try again."
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const sample = searchParams.get("sample");
    const urlParam = searchParams.get("url");
    if (sample === "trap") {
      const trapUrl = SAMPLE_URLS[1].url;
      setSearchParams({}, { replace: true });
      void runScan(trapUrl);
    } else if (urlParam) {
      setSearchParams({}, { replace: true });
      void runScan(urlParam);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-3">
          <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-ink max-w-3xl leading-[1.15]">
            Inspect any link safely before you click it.
          </h1>
          <p className="text-base sm:text-lg text-muted max-w-2xl">
            PhishGuard dissects a URL's structure, isolates the true registered domain, and estimates phishing risk using 17 lexical signals—without ever opening the page.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Scanner mode"
          className="inline-flex items-center gap-1 p-1 bg-subtle border border-border rounded-lg shrink-0 self-start md:self-end"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === "single"}
            onClick={() => setMode("single")}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === "single"
                ? "bg-surface text-ink shadow-xs"
                : "text-muted hover:text-ink"
            }`}
          >
            <Search size={13} aria-hidden="true" />
            Single Inspection
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "compare"}
            onClick={() => setMode("compare")}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === "compare"
                ? "bg-surface text-ink shadow-xs"
                : "text-muted hover:text-ink"
            }`}
          >
            <ArrowLeftRight size={13} aria-hidden="true" />
            Compare Two Links
          </button>
        </div>
      </div>

      {modelReady === false && (
        <div
          role="status"
          className="bg-caution-bg border border-caution/30 rounded-lg px-4 py-3 text-sm text-caution"
        >
          Scanner backend is currently unreachable. Ensure the server is running.
        </div>
      )}

      {mode === "compare" ? (
        <UrlCompare onInspectUrl={(url) => void runScan(url)} />
      ) : (
        <>
          <div className="bg-surface border border-border rounded-lg p-5 sm:p-6 space-y-4">
            <UrlForm
              value={inputValue}
              onChange={setInputValue}
              onSubmit={(val) => void runScan(val)}
              loading={loading}
            />

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted mr-1">Try a sample:</span>
                {SAMPLE_URLS.map((item) => (
                  <button
                    key={item.label}
                    type="button"
                    disabled={loading}
                    onClick={() => void runScan(item.url)}
                    className="px-2.5 py-1.5 text-xs font-medium bg-brand-tint hover:bg-brand hover:text-white text-brand border border-border rounded-md transition-colors whitespace-nowrap"
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              {result && (
                <button
                  type="button"
                  onClick={() => setShowMutator((prev) => !prev)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                    showMutator
                      ? "bg-brand text-white border-brand"
                      : "bg-surface text-brand border-border-strong hover:bg-brand-tint"
                  }`}
                >
                  <SlidersHorizontal size={13} aria-hidden="true" />
                  {showMutator ? "Hide Sandbox Mutator" : "Open Sandbox Mutator"}
                </button>
              )}
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="bg-danger-bg border border-danger/30 rounded-lg px-4 py-3 text-sm text-danger font-medium"
            >
              {error}
            </div>
          )}

          {showMutator && result && (
            <UrlMutator
              currentUrl={result.normalized_url}
              originalUrl={originalUrl || result.normalized_url}
              onApply={(nextUrl) => void runScan(nextUrl, true)}
              loading={loading}
            />
          )}

          {result ? (
            <ResultCard
              result={result}
              onInspectUrl={(embedded) => void runScan(embedded)}
            />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-2">
              <div className="bg-surface border border-border rounded-lg p-6 space-y-2">
                <h2 className="text-base font-semibold text-ink">
                  <span className="text-brand font-mono mr-1.5">01.</span>Isolate the Real Domain
                </h2>
                <p className="text-sm text-muted leading-relaxed">
                  Interactive anatomy separates deceptive subdomains and paths from the registered domain that actually owns the destination server.
                </p>
              </div>
              <div className="bg-surface border border-border rounded-lg p-6 space-y-2">
                <h2 className="text-base font-semibold text-ink">
                  <span className="text-brand font-mono mr-1.5">02.</span>Inspect 17 Lexical Signals
                </h2>
                <p className="text-sm text-muted leading-relaxed">
                  Measures character entropy, IP hosts, @ masking, Punycode lookalikes, and sensitive keywords with a full log-odds score breakdown.
                </p>
              </div>
              <div className="bg-surface border border-border rounded-lg p-6 space-y-3">
                <div className="flex items-center gap-2">
                  <ShieldCheck size={16} className="text-ok" aria-hidden="true" />
                  <h2 className="text-base font-semibold text-ink">
                    <span className="text-brand font-mono mr-1.5">03.</span>Zero-Fetch Safety
                  </h2>
                </div>
                <p className="text-sm text-muted leading-relaxed">
                  Links are never fetched, resolved, or opened. Practice spotting real tricks safely or triage multiple links at once.
                </p>
                <div className="flex flex-wrap gap-4 pt-1 text-xs font-semibold">
                  <Link
                    to="/dashboard"
                    className="inline-flex items-center gap-1 text-brand hover:underline"
                  >
                    Dashboard <ArrowRight size={12} aria-hidden="true" />
                  </Link>
                  <Link
                    to="/batch"
                    className="inline-flex items-center gap-1 text-brand hover:underline"
                  >
                    Batch & Email <ArrowRight size={12} aria-hidden="true" />
                  </Link>
                  <Link
                    to="/lab"
                    className="inline-flex items-center gap-1 text-brand hover:underline"
                  >
                    Training Lab <ArrowRight size={12} aria-hidden="true" />
                  </Link>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

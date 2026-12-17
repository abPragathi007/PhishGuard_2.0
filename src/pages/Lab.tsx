import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Eye,
  HelpCircle,
  RotateCcw,
} from "lucide-react";
import { useEffect, useState } from "react";
import UrlAnatomy from "../components/UrlAnatomy";
import { scanUrl } from "../services/api";
import type { ScanResponse, Verdict } from "../types/scan";

interface Challenge {
  id: string;
  channel: string;
  prompt: string;
  url: string;
  answer: Verdict;
  trick: string;
  lesson: string;
}

const CHALLENGES: Challenge[] = [
  {
    id: "c1",
    channel: "Email security notice",
    prompt:
      "You receive an urgent email claiming your PayPal account was limited. You hover over the 'Verify Identity' button and see this address:",
    url: "https://paypal.com.security-check-portal.example-verify.net/login/confirm",
    answer: "suspicious",
    trick: "Subdomain spoofing + HTTPS decoy",
    lesson:
      "Even though the URL begins with 'https://paypal.com.', the real registered domain is 'example-verify.net'. Anyone can prepend 'paypal.com' as a subdomain.",
  },
  {
    id: "c2",
    channel: "Developer workflow",
    prompt:
      "A teammate sends a link to configure two-factor authentication on your GitHub account:",
    url: "https://github.com/settings/security",
    answer: "legitimate",
    trick: "Clean official domain",
    lesson:
      "The registered domain is 'github.com' with HTTPS and no extra subdomain layers, typos, or credential traps.",
  },
  {
    id: "c3",
    channel: "Cloud workspace alert",
    prompt:
      "An automated alert asks you to re-authenticate your Google Workspace session before it expires:",
    url: "http://accounts.google.com@192.168.45.12:8080/signin/v2/identifier",
    answer: "suspicious",
    trick: "@ userinfo masking + IPv4 host",
    lesson:
      "Everything before the '@' symbol ('accounts.google.com') is treated by browsers as an ignored username. The actual server is the raw IP address 192.168.45.12 on port 8080.",
  },
  {
    id: "c4",
    channel: "SMS delivery update",
    prompt:
      "A text message says a parcel could not be delivered and asks you to confirm your billing address:",
    url: "https://dhl-express-parcel-tracking-support.com/billing/update/confirm",
    answer: "suspicious",
    trick: "Hyphenated brand-impersonation domain",
    lesson:
      "Attackers register multi-word hyphenated domains containing a trusted brand ('dhl') plus action words ('tracking', 'support', 'billing', 'update', 'confirm').",
  },
  {
    id: "c5",
    channel: "University IT portal",
    prompt:
      "An internal newsletter links to the campus portal's annual password update guide:",
    url: "https://it-support.example.edu/account/password-guide?term=fall",
    answer: "indeterminate",
    trick: "Mixed lexical signals on an educational domain",
    lesson:
      "Words like 'support', 'account', and 'password' raise the lexical score, even though legitimate IT help desks use them too. Always verify the exact domain independently.",
  },
  {
    id: "c6",
    channel: "Streaming renewal notice",
    prompt:
      "An email warns your subscription payment failed and links to this payment update page:",
    url: "https://xn--netflx-8ya.com/account/billing/update",
    answer: "suspicious",
    trick: "Punycode homoglyph domain (xn--)",
    lesson:
      "Domains starting with 'xn--' use Punycode to encode non-ASCII lookalike characters—a classic sign of an Internationalized Domain Name homograph attack.",
  },
  {
    id: "c7",
    channel: "Documentation bookmark",
    prompt:
      "A Python library README links to the official URL parsing reference:",
    url: "https://docs.python.org/3/library/urllib.parse.html",
    answer: "legitimate",
    trick: "Standard subdomain on official .org domain",
    lesson:
      "'docs' is a clean single subdomain under 'python.org', with no sensitive credential-harvesting keywords or obfuscation.",
  },
  {
    id: "c8",
    channel: "Corporate HR message",
    prompt:
      "A message claims your direct-deposit details need review and provides this link:",
    url: "http://hr.payroll-verify-login-secure.example.com/wallet/confirm?token=8812",
    answer: "suspicious",
    trick: "Unencrypted HTTP + stacked urgent keywords",
    lesson:
      "Using plain HTTP for payroll or wallet verification alongside stacked keywords ('verify', 'login', 'secure', 'wallet', 'confirm') is a severe red flag.",
  },
];

const LAB_SCORE_KEY = "phishguard_lab_best";

export default function Lab() {
  const [index, setIndex] = useState(0);
  const [choice, setChoice] = useState<Verdict | null>(null);
  const [scanResult, setScanResult] = useState<ScanResponse | null>(null);
  const [loadingScan, setLoadingScan] = useState(false);
  const [showHint, setShowHint] = useState(false);
  const [score, setScore] = useState(0);
  const [streak, setStreak] = useState(0);
  const [bestScore, setBestScore] = useState<number>(() => {
    const raw = localStorage.getItem(LAB_SCORE_KEY);
    return raw ? Number(raw) || 0 : 0;
  });

  const challenge = CHALLENGES[index];
  const isFinished = index >= CHALLENGES.length;

  useEffect(() => {
    setChoice(null);
    setScanResult(null);
    setShowHint(false);
  }, [index]);

  async function handleGuess(picked: Verdict) {
    if (choice !== null) return;
    setChoice(picked);

    const correct = picked === challenge.answer;
    const nextScore = correct ? score + 1 : score;
    setScore(nextScore);
    setStreak(correct ? streak + 1 : 0);

    if (nextScore > bestScore) {
      setBestScore(nextScore);
      localStorage.setItem(LAB_SCORE_KEY, String(nextScore));
    }

    setLoadingScan(true);
    try {
      const res = await scanUrl(challenge.url);
      setScanResult(res);
    } catch {
      setScanResult(null);
    } finally {
      setLoadingScan(false);
    }
  }

  function handleReset() {
    setIndex(0);
    setScore(0);
    setStreak(0);
    setChoice(null);
    setScanResult(null);
    setShowHint(false);
  }

  function extractRegisteredHint(rawUrl: string): string {
    try {
      const u = new URL(rawUrl);
      const parts = u.hostname.split(".");
      return parts.length >= 2 ? parts.slice(-2).join(".") : u.hostname;
    } catch {
      return "Check the host before the first /";
    }
  }

  if (isFinished) {
    const pct = Math.round((score / CHALLENGES.length) * 100);
    return (
      <div className="max-w-2xl mx-auto bg-surface border border-border rounded-lg p-8 space-y-6">
        <div className="space-y-2">
          <p className="text-xs font-medium text-muted">
            Training Lab complete
          </p>
          <h1 className="text-3xl font-bold text-ink">
            You scored {score} out of {CHALLENGES.length} ({pct}%)
          </h1>
          <p className="text-muted">
            {score >= 7
              ? "Sharp eye for registered domains, userinfo traps, and Punycode deception."
              : "Reviewing subdomain boundaries and HTTP vs. HTTPS context will sharpen your triage speed."}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div className="bg-subtle border border-border rounded-lg p-4">
            <p className="text-xs text-muted">Round score</p>
            <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
              {score} / {CHALLENGES.length}
            </p>
          </div>
          <div className="bg-subtle border border-border rounded-lg p-4">
            <p className="text-xs text-muted">Personal best</p>
            <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
              {bestScore} / {CHALLENGES.length}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={handleReset}
          className="inline-flex items-center gap-2 bg-brand text-white font-medium text-sm rounded-lg px-5 py-2.5 hover:bg-brand-hover"
        >
          <RotateCcw size={15} aria-hidden="true" />
          Restart Training Lab
        </button>
      </div>
    );
  }

  const isCorrect = choice === challenge.answer;

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-2">
          <h1 className="text-3xl sm:text-4xl font-bold text-ink">
            Spot the Phish Training Lab
          </h1>
          <p className="text-muted max-w-2xl">
            Read each link safely as plain text, inspect where it actually goes, and classify the risk before PhishGuard reveals its full lexical analysis.
          </p>
        </div>

        <div className="flex items-center gap-4 text-sm font-mono tabular-nums shrink-0">
          <span>
            Round {index + 1}/{CHALLENGES.length}
          </span>
          <span aria-hidden="true" className="text-muted">·</span>
          <span>Score {score}</span>
          <span aria-hidden="true" className="text-muted">·</span>
          <span>Streak {streak}</span>
        </div>
      </div>

      {/* Progress Track */}
      <div className="h-1.5 bg-subtle rounded-full overflow-hidden">
        <div
          className="h-full bg-brand transition-transform duration-200"
          style={{
            width: `${((index + (choice ? 1 : 0)) / CHALLENGES.length) * 100}%`,
          }}
        />
      </div>

      {/* Interactive Challenge Card */}
      <div className="bg-surface border border-border rounded-lg p-6 sm:p-8 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
          <span className="font-semibold text-ink">{challenge.channel}</span>
          <button
            type="button"
            onClick={() => setShowHint((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink"
          >
            <Eye size={13} aria-hidden="true" />
            {showHint ? "Hide domain hint" : "Show domain hint"}
          </button>
        </div>

        <p className="text-base text-ink max-w-2xl leading-relaxed">
          {challenge.prompt}
        </p>

        <div className="bg-subtle border border-border rounded-lg p-4">
          <p className="font-mono text-sm sm:text-base text-ink break-all select-all">
            {challenge.url}
          </p>
          {showHint && (
            <p className="mt-2 text-xs text-muted">
              Look closely at the host suffix:{" "}
              <span className="font-mono font-semibold text-ink">
                {extractRegisteredHint(challenge.url)}
              </span>
            </p>
          )}
        </div>

        {/* Decision Buttons */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <button
            type="button"
            disabled={choice !== null}
            onClick={() => void handleGuess("legitimate")}
            className={`flex items-center justify-center gap-2 py-3 px-4 rounded-lg border text-sm font-medium transition-colors ${
              choice === "legitimate"
                ? "border-ok bg-ok-bg text-ok"
                : "border-border-strong bg-surface hover:bg-subtle text-ink disabled:opacity-60"
            }`}
          >
            <CheckCircle2 size={16} aria-hidden="true" />
            Looks Legitimate
          </button>

          <button
            type="button"
            disabled={choice !== null}
            onClick={() => void handleGuess("indeterminate")}
            className={`flex items-center justify-center gap-2 py-3 px-4 rounded-lg border text-sm font-medium transition-colors ${
              choice === "indeterminate"
                ? "border-caution bg-caution-bg text-caution"
                : "border-border-strong bg-surface hover:bg-subtle text-ink disabled:opacity-60"
            }`}
          >
            <HelpCircle size={16} aria-hidden="true" />
            Needs Verification
          </button>

          <button
            type="button"
            disabled={choice !== null}
            onClick={() => void handleGuess("suspicious")}
            className={`flex items-center justify-center gap-2 py-3 px-4 rounded-lg border text-sm font-medium transition-colors ${
              choice === "suspicious"
                ? "border-danger bg-danger-bg text-danger"
                : "border-border-strong bg-surface hover:bg-subtle text-ink disabled:opacity-60"
            }`}
          >
            <AlertTriangle size={16} aria-hidden="true" />
            Likely Phishing
          </button>
        </div>

        {/* Immediate Feedback + Real Scanner Anatomy */}
        {choice !== null && (
          <div className="border-t border-border pt-6 space-y-6">
            <div
              className={`rounded-lg border p-4 space-y-1.5 ${
                isCorrect
                  ? "bg-ok-bg border-ok/30"
                  : "bg-danger-bg border-danger/30"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p
                  className={`text-sm font-semibold ${
                    isCorrect ? "text-ok" : "text-danger"
                  }`}
                >
                  {isCorrect
                    ? "Correct assessment"
                    : `Expected: ${challenge.answer}`}
                </p>
                <span className="text-xs text-muted font-medium">
                  Technique: {challenge.trick}
                </span>
              </div>
              <p className="text-sm text-ink leading-relaxed">
                {challenge.lesson}
              </p>
            </div>

            {loadingScan && (
              <p className="text-xs text-muted">
                Running live PhishGuard lexical inspection…
              </p>
            )}

            {scanResult && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                  <span>
                    Scanner estimate:{" "}
                    <strong className="text-ink font-mono tabular-nums">
                      {Math.round(scanResult.phishing_probability * 100)}% risk
                    </strong>{" "}
                    ({scanResult.verdict})
                  </span>
                  <span>{scanResult.signals.length} lexical traits triggered</span>
                </div>
                <UrlAnatomy parts={scanResult.parts} />
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setIndex((prev) => prev + 1)}
                className="inline-flex items-center gap-2 bg-brand text-white font-medium text-sm rounded-lg px-5 py-2.5 hover:bg-brand-hover"
              >
                {index + 1 < CHALLENGES.length
                  ? "Next Scenario"
                  : "View Final Score"}
                <ArrowRight size={15} aria-hidden="true" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ShieldCheck,
  SkipForward,
} from "lucide-react";
import { useState } from "react";
import { saveLocalProfile } from "../services/profileStore";

export const ENTRY_COMPLETED_KEY = "phishguard_entry_completed";
export const REOPEN_ENTRY_EVENT = "phishguard-reopen-entry";

export function hasCompletedEntry(): boolean {
  try {
    return Boolean(localStorage.getItem(ENTRY_COMPLETED_KEY));
  } catch {
    return false;
  }
}

export function reopenEntryGate(): void {
  localStorage.removeItem(ENTRY_COMPLETED_KEY);
  window.dispatchEvent(new CustomEvent(REOPEN_ENTRY_EVENT));
}

const GOAL_OPTIONS = [
  {
    id: "single",
    label: "Check a suspicious email or SMS link",
    detail: "Dissect one link's domain, query parameters, and phishing signals.",
    route: "/",
  },
  {
    id: "batch",
    label: "Triage multiple links from a message",
    detail: "Paste a list or an entire email body to extract and rank all URLs.",
    route: "/batch",
  },
  {
    id: "compare",
    label: "Compare a lookalike URL side by side",
    detail: "Place an official portal next to a suspect domain to spot spoofing.",
    route: "/",
  },
  {
    id: "lab",
    label: "Practice spotting phishing URL tricks",
    detail: "Train on subdomain decoys, IP masking, and Punycode lookalikes.",
    route: "/lab",
  },
] as const;

const ROLE_OPTIONS = [
  {
    id: "personal",
    label: "Everyday browsing & personal safety",
    role: "Personal Safety User",
    threshold: 60,
  },
  {
    id: "it",
    label: "IT Support / Systems Administration",
    role: "IT Administrator",
    threshold: 65,
  },
  {
    id: "soc",
    label: "Security Analyst / SOC Triage",
    role: "SOC Analyst",
    threshold: 70,
  },
  {
    id: "dev",
    label: "Software Engineer / Researcher",
    role: "Security Researcher",
    threshold: 70,
  },
] as const;

const CHECK_ONE = {
  url: "https://paypal.com.verify-billing.example-auth.net/login",
  question: "Which part of this link actually owns the destination server?",
  answer: "example-auth.net",
  options: [
    "paypal.com",
    "verify-billing.example-auth.net",
    "example-auth.net",
  ],
  explanation:
    "Even though 'paypal.com.' appears at the start, it is only a subdomain. The registered domain before the first '/' is example-auth.net.",
};

const CHECK_TWO = {
  url: "http://accounts.google.com@192.168.42.18:8080/signin",
  question: "Where would opening this link actually connect your browser?",
  answer: "192.168.42.18:8080",
  options: [
    "accounts.google.com",
    "192.168.42.18:8080",
    "google.com",
  ],
  explanation:
    "Everything before the '@' symbol is treated as an ignored username. The true host after '@' is the IPv4 server 192.168.42.18 on port 8080.",
};

export default function EntryGate({
  onEnter,
}: {
  onEnter: (suggestedRoute?: string) => void;
}) {
  const [step, setStep] = useState(0);
  const [goalId, setGoalId] = useState<string>("");
  const [roleId, setRoleId] = useState<string>("");
  const [checkOneAnswer, setCheckOneAnswer] = useState<string>("");
  const [checkTwoAnswer, setCheckTwoAnswer] = useState<string>("");

  const totalSteps = 4;

  const canAdvance =
    (step === 0 && Boolean(goalId)) ||
    (step === 1 && Boolean(roleId)) ||
    (step === 2 && Boolean(checkOneAnswer)) ||
    (step === 3 && Boolean(checkTwoAnswer));

  const readinessScore =
    (checkOneAnswer === CHECK_ONE.answer ? 1 : 0) +
    (checkTwoAnswer === CHECK_TWO.answer ? 1 : 0);

  function handleSkip() {
    localStorage.setItem(
      ENTRY_COMPLETED_KEY,
      JSON.stringify({
        status: "skipped",
        completedAt: new Date().toISOString(),
      })
    );
    onEnter();
  }

  function handleFinish() {
    const selectedGoal = GOAL_OPTIONS.find((g) => g.id === goalId);
    const selectedRole = ROLE_OPTIONS.find((r) => r.id === roleId);

    if (selectedRole) {
      saveLocalProfile({
        role: selectedRole.role,
        alertThreshold: selectedRole.threshold,
      });
    }

    localStorage.setItem(
      ENTRY_COMPLETED_KEY,
      JSON.stringify({
        status: "completed",
        goal: goalId || null,
        role: roleId || null,
        readinessScore,
        completedAt: new Date().toISOString(),
      })
    );

    onEnter(selectedGoal?.route);
  }

  return (
    <div className="min-h-screen flex flex-col bg-canvas text-ink">
      {/* Minimal Formal Header */}
      <header className="bg-header text-white border-b border-brand">
        <div className="max-w-4xl mx-auto px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck size={18} className="text-gold" aria-hidden="true" />
            <span className="font-display text-lg font-bold tracking-tight text-white">
              PhishGuard
            </span>
          </div>

          <button
            type="button"
            onClick={handleSkip}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border border-white/25 text-white hover:bg-white/10 transition-colors whitespace-nowrap"
          >
            Skip to main website
            <SkipForward size={13} aria-hidden="true" />
          </button>
        </div>
      </header>

      {/* Main Centered Questionnaire */}
      <main className="flex-1 flex flex-col justify-center max-w-3xl w-full mx-auto px-6 py-10 space-y-6">
        <div className="space-y-2">
          <p className="text-xs font-semibold text-brand font-mono tabular-nums">
            Pre-Entry Security Check · Question {step + 1} of {totalSteps}
          </p>
          <h1 className="text-2xl sm:text-4xl font-bold tracking-tight text-ink">
            Quick check before entering PhishGuard
          </h1>
          <p className="text-sm sm:text-base text-muted max-w-2xl">
            Answer four short link-safety questions to personalize your analyst workspace, or skip straight into the main website.
          </p>
        </div>

        {/* Step Progress Track */}
        <div className="h-1.5 bg-subtle rounded-full overflow-hidden">
          <div
            className="h-full bg-brand transition-all duration-200"
            style={{ width: `${((step + 1) / totalSteps) * 100}%` }}
          />
        </div>

        {/* Question Card */}
        <div className="bg-surface border border-border rounded-lg p-6 sm:p-8 space-y-6">
          {step === 0 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">
                  What brings you to PhishGuard today?
                </h2>
                <p className="text-xs text-muted">
                  Choose your starting workflow so we can take you right where you need.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {GOAL_OPTIONS.map((opt) => {
                  const selected = goalId === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setGoalId(opt.id)}
                      className={`text-left p-4 rounded-lg border transition-colors space-y-1 ${
                        selected
                          ? "border-brand bg-brand-tint"
                          : "border-border bg-canvas/50 hover:border-border-strong hover:bg-subtle/60"
                      }`}
                    >
                      <p className="text-sm font-semibold text-ink">
                        {opt.label}
                      </p>
                      <p className="text-xs text-muted leading-relaxed">
                        {opt.detail}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {step === 1 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">
                  How do you use link inspection tools?
                </h2>
                <p className="text-xs text-muted">
                  This sets your default role title and high-risk highlight threshold in your profile.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {ROLE_OPTIONS.map((opt) => {
                  const selected = roleId === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setRoleId(opt.id)}
                      className={`text-left p-4 rounded-lg border transition-colors space-y-1 ${
                        selected
                          ? "border-brand bg-brand-tint"
                          : "border-border bg-canvas/50 hover:border-border-strong hover:bg-subtle/60"
                      }`}
                    >
                      <p className="text-sm font-semibold text-ink">
                        {opt.label}
                      </p>
                      <p className="text-xs text-muted font-mono tabular-nums">
                        {opt.role} · {opt.threshold}% alert threshold
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">
                  {CHECK_ONE.question}
                </h2>
                <p className="text-xs text-muted">
                  Spot-the-trick warmup (displayed safely as plain text).
                </p>
              </div>

              <div className="bg-subtle border border-border rounded-md p-4">
                <p className="font-mono text-sm text-ink break-all select-all">
                  {CHECK_ONE.url}
                </p>
              </div>

              <div className="grid grid-cols-1 gap-2.5">
                {CHECK_ONE.options.map((opt) => {
                  const selected = checkOneAnswer === opt;
                  const isCorrect = opt === CHECK_ONE.answer;
                  let cls =
                    "border-border bg-canvas/50 hover:border-border-strong hover:bg-subtle/60 text-ink";
                  if (checkOneAnswer) {
                    if (isCorrect) {
                      cls = "border-ok bg-ok-bg text-ok";
                    } else if (selected) {
                      cls = "border-danger bg-danger-bg text-danger";
                    } else {
                      cls = "border-border bg-canvas/40 text-muted opacity-70";
                    }
                  }
                  return (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => setCheckOneAnswer(opt)}
                      className={`text-left px-4 py-3 rounded-lg border font-mono text-sm transition-colors flex items-center justify-between gap-2 ${cls}`}
                    >
                      <span>{opt}</span>
                      {checkOneAnswer && isCorrect && (
                        <CheckCircle2 size={16} aria-hidden="true" />
                      )}
                      {checkOneAnswer && selected && !isCorrect && (
                        <AlertTriangle size={16} aria-hidden="true" />
                      )}
                    </button>
                  );
                })}
              </div>

              {checkOneAnswer && (
                <p className="text-xs text-ink bg-subtle/70 border border-border rounded-md p-3 leading-relaxed">
                  {CHECK_ONE.explanation}
                </p>
              )}
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">
                  {CHECK_TWO.question}
                </h2>
                <p className="text-xs text-muted">
                  Final readiness check before opening the PhishGuard workspace.
                </p>
              </div>

              <div className="bg-subtle border border-border rounded-md p-4">
                <p className="font-mono text-sm text-ink break-all select-all">
                  {CHECK_TWO.url}
                </p>
              </div>

              <div className="grid grid-cols-1 gap-2.5">
                {CHECK_TWO.options.map((opt) => {
                  const selected = checkTwoAnswer === opt;
                  const isCorrect = opt === CHECK_TWO.answer;
                  let cls =
                    "border-border bg-canvas/50 hover:border-border-strong hover:bg-subtle/60 text-ink";
                  if (checkTwoAnswer) {
                    if (isCorrect) {
                      cls = "border-ok bg-ok-bg text-ok";
                    } else if (selected) {
                      cls = "border-danger bg-danger-bg text-danger";
                    } else {
                      cls = "border-border bg-canvas/40 text-muted opacity-70";
                    }
                  }
                  return (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => setCheckTwoAnswer(opt)}
                      className={`text-left px-4 py-3 rounded-lg border font-mono text-sm transition-colors flex items-center justify-between gap-2 ${cls}`}
                    >
                      <span>{opt}</span>
                      {checkTwoAnswer && isCorrect && (
                        <CheckCircle2 size={16} aria-hidden="true" />
                      )}
                      {checkTwoAnswer && selected && !isCorrect && (
                        <AlertTriangle size={16} aria-hidden="true" />
                      )}
                    </button>
                  );
                })}
              </div>

              {checkTwoAnswer && (
                <div className="space-y-2 bg-subtle/70 border border-border rounded-md p-3.5 text-xs leading-relaxed">
                  <p className="text-ink">{CHECK_TWO.explanation}</p>
                  <p className="font-semibold text-brand font-mono tabular-nums">
                    Readiness score: {readinessScore} / 2 URL checks correct
                  </p>
                </div>
              )}
            </div>
          )}

          {/* Card Footer Actions */}
          <div className="pt-4 border-t border-border flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-4">
              {step > 0 && (
                <button
                  type="button"
                  onClick={() => setStep((s) => Math.max(0, s - 1))}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink"
                >
                  <ArrowLeft size={13} aria-hidden="true" />
                  Back
                </button>
              )}
              <button
                type="button"
                onClick={handleSkip}
                className="text-xs font-medium text-muted underline hover:text-ink"
              >
                Skip questions & enter site
              </button>
            </div>

            {step < totalSteps - 1 ? (
              <button
                type="button"
                disabled={!canAdvance}
                onClick={() => setStep((s) => Math.min(totalSteps - 1, s + 1))}
                className="inline-flex items-center gap-1.5 bg-brand text-white text-sm font-medium rounded-md px-5 py-2.5 hover:bg-brand-hover disabled:opacity-45"
              >
                Next Question
                <ArrowRight size={14} aria-hidden="true" />
              </button>
            ) : (
              <button
                type="button"
                disabled={!canAdvance}
                onClick={handleFinish}
                className="inline-flex items-center gap-1.5 bg-brand text-white text-sm font-medium rounded-md px-5 py-2.5 hover:bg-brand-hover disabled:opacity-45"
              >
                Enter Main Website
                <ArrowRight size={14} aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}

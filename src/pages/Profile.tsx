import type { User } from "@supabase/supabase-js";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Download,
  HelpCircle,
  KeyRound,
  LogOut,
  RotateCcw,
  Save,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { reopenEntryGate } from "../components/EntryGate";
import { getReports } from "../services/api";
import {
  extractDomainFromUrl,
  readLocalHistory,
  type LocalScanRecord,
} from "../services/historyStore";
import {
  getInitials,
  loadProfileState,
  persistProfile,
  resetLocalProfile,
  type UserProfile,
} from "../services/profileStore";
import { supabase, supabaseConfigured } from "../services/supabase";
import type { UrlReport } from "../types/scan";

const LAB_SCORE_KEY = "phishguard_lab_best";

export default function Profile() {
  const [profile, setProfile] = useState<UserProfile>(() => ({
    displayName: "Security Analyst",
    email: "",
    role: "Threat Triage Analyst",
    organization: "PhishGuard Workspace",
    department: "Security Operations",
    location: "",
    bio: "",
    alertThreshold: 70,
    autoDefangCopy: true,
    updatedAt: "",
  }));
  const [user, setUser] = useState<User | null>(null);
  const [history, setHistory] = useState<LocalScanRecord[]>([]);
  const [reports, setReports] = useState<UrlReport[]>([]);
  const [labBest, setLabBest] = useState<number>(0);

  const [saving, setSaving] = useState(false);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);

  const [authMode, setAuthMode] = useState<"signin" | "signup">("signin");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authSuccess, setAuthSuccess] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function init() {
      const localHist = readLocalHistory();
      const rawLab = localStorage.getItem(LAB_SCORE_KEY);
      if (active) {
        setHistory(localHist);
        setLabBest(rawLab ? Number(rawLab) || 0 : 0);
      }

      getReports()
        .then((res) => {
          if (active) setReports(res.reports);
        })
        .catch(() => {
          if (active) setReports([]);
        });

      const state = await loadProfileState();
      if (!active) return;
      setProfile(state.profile);
      setUser(state.user);

      if (supabaseConfigured && supabase && state.user) {
        const { data } = await supabase
          .from("scans")
          .select(
            "id,user_id,url,normalized_url,verdict,phishing_probability,model_version,created_at"
          )
          .eq("user_id", state.user.id)
          .order("created_at", { ascending: false });

        if (active && data && data.length > 0) {
          const seen = new Set<string>();
          const merged = [...(data as LocalScanRecord[]), ...localHist].filter(
            (r) => {
              const k = r.id ?? `${r.url}-${r.created_at ?? ""}-${r.verdict}`;
              if (seen.has(k)) return false;
              seen.add(k);
              return true;
            }
          );
          setHistory(merged);
        }
      }
    }

    void init();
    return () => {
      active = false;
    };
  }, []);

  const stats = useMemo(() => {
    const total = history.length;
    let suspicious = 0;
    let indeterminate = 0;
    let legitimate = 0;
    let riskSum = 0;
    const domainCounts = new Map<string, { count: number; maxRisk: number }>();

    for (const item of history) {
      if (item.verdict === "suspicious") suspicious++;
      else if (item.verdict === "indeterminate") indeterminate++;
      else legitimate++;

      const pct = Math.round(item.phishing_probability * 100);
      riskSum += pct;

      const dom =
        item.registered_domain ||
        extractDomainFromUrl(item.normalized_url || item.url);
      const prev = domainCounts.get(dom) ?? { count: 0, maxRisk: 0 };
      prev.count++;
      prev.maxRisk = Math.max(prev.maxRisk, pct);
      domainCounts.set(dom, prev);
    }

    const avgRisk = total > 0 ? Math.round((riskSum / total) * 10) / 10 : 0;
    const topDomains = Array.from(domainCounts.entries())
      .map(([domain, info]) => ({ domain, ...info }))
      .sort((a, b) => b.count - a.count || b.maxRisk - a.maxRisk)
      .slice(0, 5);

    return {
      total,
      suspicious,
      indeterminate,
      legitimate,
      avgRisk,
      topDomains,
    };
  }, [history]);

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSaveNotice(null);
    try {
      const cleaned: UserProfile = {
        ...profile,
        displayName: profile.displayName.trim() || "Security Analyst",
        email: profile.email.trim(),
        role: profile.role.trim() || "Threat Triage Analyst",
        organization: profile.organization.trim() || "PhishGuard Workspace",
        department: profile.department.trim(),
        location: profile.location.trim(),
        bio: profile.bio.trim(),
      };
      const res = await persistProfile(cleaned);
      setProfile(res.profile);
      setSaveNotice(
        res.syncedCloud
          ? "Profile details saved locally and synced to your session."
          : "Profile details saved locally in this browser."
      );
      setTimeout(() => setSaveNotice(null), 3500);
    } finally {
      setSaving(false);
    }
  }

  function handleResetDefaults() {
    const next = resetLocalProfile();
    setProfile(next);
    setSaveNotice("Profile reset to default analyst settings.");
    setTimeout(() => setSaveNotice(null), 3000);
  }

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!supabase) return;
    setAuthBusy(true);
    setAuthError(null);
    setAuthSuccess(null);

    try {
      const email = authEmail.trim();
      if (!email || !authPassword) {
        setAuthError("Enter both an email address and password.");
        return;
      }

      if (authMode === "signup") {
        const { data, error } = await supabase.auth.signUp({
          email,
          password: authPassword,
          options: {
            data: {
              display_name: profile.displayName,
              phishguard_profile: { ...profile, email },
            },
          },
        });
        if (error) {
          setAuthError(error.message);
          return;
        }
        if (data.user) {
          setUser(data.user);
          const merged = { ...profile, email };
          await persistProfile(merged);
          setProfile(merged);
          setAuthSuccess(
            data.session
              ? "Account created and signed in."
              : "Account created. Check your inbox to confirm your email address."
          );
          setAuthPassword("");
        }
      } else {
        const { data, error } = await supabase.auth.signInWithPassword({
          email,
          password: authPassword,
        });
        if (error) {
          setAuthError(error.message);
          return;
        }
        if (data.user) {
          setUser(data.user);
          const state = await loadProfileState();
          setProfile(state.profile);
          setAuthSuccess("Signed in to your Supabase account.");
          setAuthPassword("");
        }
      }
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleSignOut() {
    if (!supabase) return;
    await supabase.auth.signOut();
    setUser(null);
    setAuthSuccess("Signed out. Local profile details remain intact.");
  }

  function exportUserData() {
    const payload = {
      exported_at: new Date().toISOString(),
      profile,
      account: user
        ? {
            id: user.id,
            email: user.email ?? null,
            is_anonymous: Boolean(user.is_anonymous),
            created_at: user.created_at,
          }
        : { mode: "local_browser" },
      summary: {
        total_scans: stats.total,
        suspicious_scans: stats.suspicious,
        legitimate_scans: stats.legitimate,
        indeterminate_scans: stats.indeterminate,
        mean_risk_percent: stats.avgRisk,
        training_lab_best: labBest,
        flagged_reports: reports.length,
      },
      recent_scans: history.slice(0, 50),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "phishguard-user-profile.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  const initials = getInitials(profile.displayName);
  const accountTypeLabel = !supabaseConfigured
    ? "Browser-Local Workspace"
    : user && !user.is_anonymous && user.email
      ? "Authenticated Cloud Account"
      : user?.is_anonymous
        ? "Anonymous Cloud Sync"
        : "Local Session (Not Signed In)";

  return (
    <div className="space-y-8">
      {/* Identity Overview Banner */}
      <div className="bg-surface border border-border rounded-lg p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="flex items-start sm:items-center gap-5">
          <div
            aria-hidden="true"
            className="w-16 h-16 rounded-lg bg-header text-white border border-brand flex items-center justify-center font-display text-xl font-bold tracking-tight shrink-0"
          >
            {initials}
          </div>

          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
              <span className="inline-flex items-center gap-1 font-semibold text-brand">
                <UserCheck size={13} aria-hidden="true" />
                {accountTypeLabel}
              </span>
              {profile.updatedAt && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    Updated {new Date(profile.updatedAt).toLocaleDateString()}
                  </span>
                </>
              )}
            </div>

            <h1 className="text-2xl sm:text-3xl font-bold text-ink truncate">
              {profile.displayName}
            </h1>

            <p className="text-sm text-muted">
              {profile.role}
              {profile.organization ? ` · ${profile.organization}` : ""}
              {profile.department ? ` · ${profile.department}` : ""}
              {profile.location ? ` · ${profile.location}` : ""}
            </p>

            {(user?.email || profile.email) && (
              <p className="font-mono text-xs text-ink">
                {user?.email || profile.email}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={reopenEntryGate}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-border rounded-md bg-surface hover:bg-subtle text-ink whitespace-nowrap"
          >
            <RotateCcw size={13} aria-hidden="true" />
            Entry Questions
          </button>
          <button
            type="button"
            onClick={exportUserData}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-border rounded-md bg-surface hover:bg-subtle text-ink whitespace-nowrap"
          >
            <Download size={13} aria-hidden="true" />
            Export Profile JSON
          </button>
          <Link
            to="/dashboard"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-brand text-white rounded-md hover:bg-brand-hover whitespace-nowrap"
          >
            View Analytics Dashboard
            <ArrowRight size={13} aria-hidden="true" />
          </Link>
        </div>
      </div>

      {/* Main Two-Column Content */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: User Details Editor + Account Session */}
        <div className="lg:col-span-7 space-y-6">
          <form
            onSubmit={handleSaveProfile}
            className="bg-surface border border-border rounded-lg p-6 space-y-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-4">
              <div>
                <h2 className="text-lg font-semibold text-ink">User Details</h2>
                <p className="text-xs text-muted mt-0.5">
                  Manage your analyst identity, organization metadata, and triage thresholds.
                </p>
              </div>
              {saveNotice && (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ok">
                  <Check size={14} aria-hidden="true" />
                  {saveNotice}
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="profile-name"
                  className="block text-xs font-semibold text-ink"
                >
                  Display Name
                </label>
                <input
                  id="profile-name"
                  type="text"
                  required
                  maxLength={80}
                  value={profile.displayName}
                  onChange={(e) =>
                    setProfile((p) => ({ ...p, displayName: e.target.value }))
                  }
                  className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink focus:border-ink focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="profile-email"
                  className="block text-xs font-semibold text-ink"
                >
                  Contact Email
                </label>
                <input
                  id="profile-email"
                  type="email"
                  maxLength={120}
                  value={profile.email}
                  onChange={(e) =>
                    setProfile((p) => ({ ...p, email: e.target.value }))
                  }
                  placeholder="analyst@organization.org"
                  className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="profile-role"
                  className="block text-xs font-semibold text-ink"
                >
                  Role / Title
                </label>
                <input
                  id="profile-role"
                  type="text"
                  maxLength={80}
                  value={profile.role}
                  onChange={(e) =>
                    setProfile((p) => ({ ...p, role: e.target.value }))
                  }
                  placeholder="SOC Analyst"
                  className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink focus:border-ink focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="profile-org"
                  className="block text-xs font-semibold text-ink"
                >
                  Organization / Team
                </label>
                <input
                  id="profile-org"
                  type="text"
                  maxLength={80}
                  value={profile.organization}
                  onChange={(e) =>
                    setProfile((p) => ({ ...p, organization: e.target.value }))
                  }
                  placeholder="PhishGuard Workspace"
                  className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink focus:border-ink focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="profile-dept"
                  className="block text-xs font-semibold text-ink"
                >
                  Department
                </label>
                <input
                  id="profile-dept"
                  type="text"
                  maxLength={80}
                  value={profile.department}
                  onChange={(e) =>
                    setProfile((p) => ({ ...p, department: e.target.value }))
                  }
                  placeholder="Security Operations"
                  className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink focus:border-ink focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="profile-location"
                  className="block text-xs font-semibold text-ink"
                >
                  Location / Timezone
                </label>
                <input
                  id="profile-location"
                  type="text"
                  maxLength={80}
                  value={profile.location}
                  onChange={(e) =>
                    setProfile((p) => ({ ...p, location: e.target.value }))
                  }
                  placeholder="e.g. UTC+05:30 / Remote"
                  className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="profile-bio"
                className="block text-xs font-semibold text-ink"
              >
                Analyst Notes & Focus
              </label>
              <textarea
                id="profile-bio"
                rows={3}
                maxLength={300}
                value={profile.bio}
                onChange={(e) =>
                  setProfile((p) => ({ ...p, bio: e.target.value }))
                }
                placeholder="Describe your primary triage focus or escalation workflow…"
                className="w-full px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none"
              />
            </div>

            {/* Scanner Preferences */}
            <div className="border-t border-border pt-4 grid grid-cols-1 sm:grid-cols-2 gap-4 items-center">
              <div className="space-y-1.5">
                <label
                  htmlFor="profile-threshold"
                  className="block text-xs font-semibold text-ink"
                >
                  Personal High-Risk Highlight Threshold
                </label>
                <select
                  id="profile-threshold"
                  value={profile.alertThreshold}
                  onChange={(e) =>
                    setProfile((p) => ({
                      ...p,
                      alertThreshold: Number(e.target.value),
                    }))
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-canvas border border-border-strong rounded-md text-ink"
                >
                  <option value={50}>50% (Strict)</option>
                  <option value={60}>60% (Elevated)</option>
                  <option value={70}>70% (Standard Default)</option>
                  <option value={80}>80% (High Confidence Only)</option>
                </select>
              </div>

              <label className="flex items-start gap-2.5 text-xs text-ink pt-2 sm:pt-5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={profile.autoDefangCopy}
                  onChange={(e) =>
                    setProfile((p) => ({
                      ...p,
                      autoDefangCopy: e.target.checked,
                    }))
                  }
                  className="mt-0.5 rounded border-border-strong text-brand"
                />
                <span>
                  <strong className="block font-semibold">
                    Always defang copied links
                  </strong>
                  <span className="text-muted">
                    Use hxxp:// and [.] when exporting or sharing audit links.
                  </span>
                </span>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-border">
              <button
                type="button"
                onClick={handleResetDefaults}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink"
              >
                <RotateCcw size={13} aria-hidden="true" />
                Reset to defaults
              </button>

              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-2 bg-brand text-white text-sm font-medium rounded-md px-5 py-2.5 hover:bg-brand-hover disabled:opacity-50"
              >
                <Save size={14} aria-hidden="true" />
                {saving ? "Saving…" : "Save User Details"}
              </button>
            </div>
          </form>

          {/* Session & Account Authentication */}
          <div className="bg-surface border border-border rounded-lg p-6 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-ink">
                  Account & Session Details
                </h2>
                <p className="text-xs text-muted mt-0.5">
                  {supabaseConfigured
                    ? "Connect or manage your Supabase account to sync your profile and scan log across devices."
                    : "Supabase credentials are not set; user details and scan logs stay securely inside your browser."}
                </p>
              </div>
              <ShieldCheck size={18} className="text-brand shrink-0" aria-hidden="true" />
            </div>

            <dl className="divide-y divide-border text-xs bg-subtle/40 border border-border rounded-md px-4">
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-muted">Session Mode</dt>
                <dd className="font-medium text-ink">{accountTypeLabel}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-muted">Session Identifier</dt>
                <dd className="font-mono text-ink truncate max-w-[220px]">
                  {user ? user.id : "browser-local-session"}
                </dd>
              </div>
              {user?.created_at && (
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-muted">Account Created</dt>
                  <dd className="font-mono tabular-nums text-ink">
                    {new Date(user.created_at).toLocaleString()}
                  </dd>
                </div>
              )}
              {user?.last_sign_in_at && (
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-muted">Last Sign-In</dt>
                  <dd className="font-mono tabular-nums text-ink">
                    {new Date(user.last_sign_in_at).toLocaleString()}
                  </dd>
                </div>
              )}
            </dl>

            {supabaseConfigured && (
              <>
                {user && !user.is_anonymous && user.email ? (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    <p className="text-xs text-muted">
                      Signed in as{" "}
                      <span className="font-mono font-semibold text-ink">
                        {user.email}
                      </span>
                    </p>
                    <button
                      type="button"
                      onClick={() => void handleSignOut()}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-border rounded-md bg-surface hover:bg-danger-bg hover:text-danger text-ink"
                    >
                      <LogOut size={13} aria-hidden="true" />
                      Sign Out
                    </button>
                  </div>
                ) : (
                  <form
                    onSubmit={handleAuthSubmit}
                    className="border-t border-border pt-4 space-y-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                        <KeyRound size={13} aria-hidden="true" />
                        Optional Cloud Sign-In
                      </span>
                      <div className="inline-flex items-center gap-1 p-1 bg-subtle rounded-md">
                        <button
                          type="button"
                          onClick={() => {
                            setAuthMode("signin");
                            setAuthError(null);
                          }}
                          className={`px-2.5 py-1 text-xs font-medium rounded ${
                            authMode === "signin"
                              ? "bg-surface text-ink shadow-xs"
                              : "text-muted hover:text-ink"
                          }`}
                        >
                          Sign In
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setAuthMode("signup");
                            setAuthError(null);
                          }}
                          className={`px-2.5 py-1 text-xs font-medium rounded ${
                            authMode === "signup"
                              ? "bg-surface text-ink shadow-xs"
                              : "text-muted hover:text-ink"
                          }`}
                        >
                          Create Account
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <input
                        type="email"
                        required
                        value={authEmail}
                        onChange={(e) => setAuthEmail(e.target.value)}
                        placeholder="you@example.com"
                        aria-label="Account email"
                        className="px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink"
                      />
                      <input
                        type="password"
                        required
                        minLength={6}
                        value={authPassword}
                        onChange={(e) => setAuthPassword(e.target.value)}
                        placeholder="Password (min 6 chars)"
                        aria-label="Account password"
                        className="px-3 py-2 text-sm bg-canvas border border-border-strong rounded-md text-ink"
                      />
                    </div>

                    {authError && (
                      <p role="alert" className="text-xs text-danger font-medium">
                        {authError}
                      </p>
                    )}
                    {authSuccess && (
                      <p role="status" className="text-xs text-ok font-medium">
                        {authSuccess}
                      </p>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={authBusy}
                        className="bg-brand text-white text-xs font-medium rounded-md px-4 py-2 hover:bg-brand-hover disabled:opacity-50"
                      >
                        {authBusy
                          ? "Authenticating…"
                          : authMode === "signup"
                            ? "Create Cloud Account"
                            : "Sign In to Sync"}
                      </button>
                    </div>
                  </form>
                )}
              </>
            )}
          </div>
        </div>

        {/* Right: User Activity Summary, Top Domains & Recent Scans */}
        <div className="lg:col-span-5 space-y-6">
          <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
            <h2 className="text-base font-semibold text-ink">
              Personal Activity Summary
            </h2>
            <div className="grid grid-cols-2 gap-3">
              <div className="bg-subtle/60 border border-border rounded-md p-3.5">
                <p className="text-xs text-muted">URLs Inspected</p>
                <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
                  {stats.total}
                </p>
              </div>
              <div className="bg-subtle/60 border border-border rounded-md p-3.5">
                <p className="text-xs text-danger font-medium">
                  High Risk ({profile.alertThreshold}%+)
                </p>
                <p className="text-2xl font-bold font-mono tabular-nums text-danger mt-1">
                  {
                    history.filter(
                      (h) =>
                        Math.round(h.phishing_probability * 100) >=
                        profile.alertThreshold
                    ).length
                  }
                </p>
              </div>
              <div className="bg-subtle/60 border border-border rounded-md p-3.5">
                <p className="text-xs text-brand font-medium">
                  Training Lab Best
                </p>
                <p className="text-2xl font-bold font-mono tabular-nums text-brand mt-1">
                  {labBest} / 8
                </p>
              </div>
              <div className="bg-subtle/60 border border-border rounded-md p-3.5">
                <p className="text-xs text-muted">Flagged Reports</p>
                <p className="text-2xl font-bold font-mono tabular-nums text-ink mt-1">
                  {reports.length}
                </p>
              </div>
            </div>
          </div>

          <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
            <div className="flex items-baseline justify-between gap-2">
              <h2 className="text-base font-semibold text-ink">
                Frequently Checked Hosts
              </h2>
              <Link
                to="/dashboard"
                className="text-xs font-medium text-brand hover:underline"
              >
                Full analytics
              </Link>
            </div>

            {stats.topDomains.length === 0 ? (
              <p className="text-xs text-muted">
                No domain history recorded yet. Inspect a link in the Scanner to populate host stats.
              </p>
            ) : (
              <div className="divide-y divide-border">
                {stats.topDomains.map((d) => (
                  <div
                    key={d.domain}
                    className="py-2.5 first:pt-0 last:pb-0 flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-mono font-medium text-ink truncate">
                        {d.domain}
                      </p>
                      <p className="text-muted tabular-nums">
                        {d.count} scan{d.count === 1 ? "" : "s"}
                      </p>
                    </div>
                    <span
                      className={`font-mono font-semibold tabular-nums shrink-0 ${
                        d.maxRisk >= profile.alertThreshold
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
            )}
          </div>

          <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
            <div className="flex items-baseline justify-between gap-2">
              <h2 className="text-base font-semibold text-ink">
                Recent User Scans
              </h2>
              <Link
                to="/history"
                className="text-xs font-medium text-brand hover:underline"
              >
                All history
              </Link>
            </div>

            {history.length === 0 ? (
              <p className="text-xs text-muted">
                Your latest scanned URLs will appear here for quick re-inspection.
              </p>
            ) : (
              <div className="divide-y divide-border">
                {history.slice(0, 5).map((item, idx) => (
                  <div
                    key={item.id ?? `${item.url}-${idx}`}
                    className="py-2.5 first:pt-0 last:pb-0 space-y-1"
                  >
                    <p className="font-mono text-xs text-ink truncate">
                      {item.url}
                    </p>
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="inline-flex items-center gap-1 font-medium">
                        {item.verdict === "suspicious" && (
                          <AlertTriangle
                            size={12}
                            className="text-danger"
                            aria-hidden="true"
                          />
                        )}
                        {item.verdict === "indeterminate" && (
                          <HelpCircle
                            size={12}
                            className="text-caution"
                            aria-hidden="true"
                          />
                        )}
                        {item.verdict === "legitimate" && (
                          <CheckCircle2
                            size={12}
                            className="text-ok"
                            aria-hidden="true"
                          />
                        )}
                        <span className="capitalize text-muted">
                          {item.verdict} ·{" "}
                          <span className="font-mono tabular-nums">
                            {Math.round(item.phishing_probability * 100)}%
                          </span>
                        </span>
                      </span>
                      <Link
                        to={`/?url=${encodeURIComponent(item.url)}`}
                        className="font-medium text-brand hover:underline"
                      >
                        Inspect
                      </Link>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

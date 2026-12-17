import { RotateCcw, SlidersHorizontal } from "lucide-react";

interface Props {
  currentUrl: string;
  originalUrl: string;
  onApply: (nextUrl: string) => void;
  loading: boolean;
}

export default function UrlMutator({
  currentUrl,
  originalUrl,
  onApply,
  loading,
}: Props) {
  function safeParse(raw: string): URL | null {
    try {
      const normalized = raw.includes("://") ? raw : `http://${raw}`;
      return new URL(normalized);
    } catch {
      return null;
    }
  }

  const parsed = safeParse(currentUrl);
  const isHttps = parsed?.protocol === "https:";
  const hasSpoofSubdomain =
    parsed?.hostname.startsWith("login.verify.") ?? false;
  const hasAtTrick = Boolean(parsed?.username);
  const hasBaitPath =
    (parsed?.pathname.includes("/account/billing/confirm") ?? false);
  const isRawIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed?.hostname ?? "");

  function mutate(fn: (u: URL) => void) {
    const base = safeParse(currentUrl);
    if (!base) return;
    fn(base);
    onApply(base.toString());
  }

  return (
    <div className="border border-border rounded-lg bg-surface p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <SlidersHorizontal size={16} className="text-muted" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-ink">
            URL Sandbox Mutator
          </h3>
        </div>
        <button
          type="button"
          disabled={loading || currentUrl === originalUrl}
          onClick={() => onApply(originalUrl)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink disabled:opacity-40 whitespace-nowrap"
        >
          <RotateCcw size={13} aria-hidden="true" />
          Reset to original
        </button>
      </div>

      <p className="text-xs text-muted">
        Toggle common URL manipulation techniques to see how lexical features and risk probability react in real time.
      </p>

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={loading || !parsed}
          onClick={() =>
            mutate((u) => {
              u.protocol = isHttps ? "http:" : "https:";
            })
          }
          className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
            !isHttps
              ? "bg-brand text-white border-brand"
              : "bg-subtle text-ink border-border hover:border-border-strong"
          }`}
        >
          {isHttps ? "Switch to HTTP" : "Switch to HTTPS"}
        </button>

        <button
          type="button"
          disabled={loading || !parsed || isRawIp}
          onClick={() =>
            mutate((u) => {
              u.hostname = hasSpoofSubdomain
                ? u.hostname.replace(/^login\.verify\./, "")
                : `login.verify.${u.hostname}`;
            })
          }
          className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
            hasSpoofSubdomain
              ? "bg-brand text-white border-brand"
              : "bg-subtle text-ink border-border hover:border-border-strong"
          }`}
        >
          {hasSpoofSubdomain ? "Remove spoof subdomain" : "Add login.verify. subdomain"}
        </button>

        <button
          type="button"
          disabled={loading || !parsed}
          onClick={() =>
            mutate((u) => {
              u.username = hasAtTrick ? "" : "accounts.google.com";
            })
          }
          className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
            hasAtTrick
              ? "bg-brand text-white border-brand"
              : "bg-subtle text-ink border-border hover:border-border-strong"
          }`}
        >
          {hasAtTrick ? "Remove @ userinfo" : "Inject @ destination mask"}
        </button>

        <button
          type="button"
          disabled={loading || !parsed}
          onClick={() =>
            mutate((u) => {
              if (hasBaitPath) {
                u.pathname = "/";
                u.search = "";
              } else {
                u.pathname = "/account/billing/confirm";
                u.search = "?session=verify-wallet";
              }
            })
          }
          className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
            hasBaitPath
              ? "bg-brand text-white border-brand"
              : "bg-subtle text-ink border-border hover:border-border-strong"
          }`}
        >
          {hasBaitPath ? "Clear keyword bait path" : "Append billing/verify bait"}
        </button>

        <button
          type="button"
          disabled={loading || !parsed}
          onClick={() =>
            mutate((u) => {
              if (isRawIp) {
                const orig = safeParse(originalUrl);
                u.hostname = orig && !/^\d{1,3}(\.\d{1,3}){3}$/.test(orig.hostname)
                  ? orig.hostname
                  : "example.com";
                u.port = "";
              } else {
                u.hostname = "192.168.42.18";
                u.port = "8443";
              }
            })
          }
          className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
            isRawIp
              ? "bg-ink text-surface border-ink"
              : "bg-subtle text-ink border-border hover:border-border-strong"
          }`}
        >
          {isRawIp ? "Restore hostname" : "Swap host to IP + port"}
        </button>
      </div>
    </div>
  );
}

import { useState } from "react";
import type { URLParts } from "../types/scan";

type SegmentKey = "scheme" | "subdomain" | "domain" | "port" | "path" | "query";

interface SegmentInfo {
  key: SegmentKey;
  text: string;
  label: string;
  controller: string;
  explanation: string;
  tone: string;
}

export default function UrlAnatomy({ parts }: { parts: URLParts }) {
  const [selectedKey, setSelectedKey] = useState<SegmentKey>("domain");

  const registeredDomain = parts.suffix
    ? `${parts.domain}.${parts.suffix}`
    : parts.domain;

  const segments: SegmentInfo[] = [
    {
      key: "scheme",
      text: `${parts.scheme}://`,
      label: "Protocol Scheme",
      controller: "Transport protocol",
      explanation:
        parts.scheme === "https"
          ? "HTTPS encrypts traffic between your browser and the server, but attackers easily obtain free HTTPS certificates too."
          : "Plain HTTP sends data unencrypted. Never submit passwords or payment information over HTTP.",
      tone: "border-border-strong text-muted",
    },
    ...(parts.subdomain
      ? [
          {
            key: "subdomain" as const,
            text: `${parts.subdomain}.`,
            label: "Subdomain",
            controller: "Controlled freely by domain owner",
            explanation:
              "Anyone who owns a domain can create arbitrary subdomains like 'paypal.com' or 'login.secure' before the real registered domain.",
            tone: "border-caution text-caution",
          },
        ]
      : []),
    {
      key: "domain",
      text: registeredDomain,
      label: "Registered Domain",
      controller: "Actual destination authority",
      explanation:
        "This is the actual site your browser connects to. Verify this exact spelling before trusting the link—look closely for extra words, hyphens, or lookalike digits.",
      tone: "border-brand text-brand font-semibold",
    },
    ...(parts.port !== null
      ? [
          {
            key: "port" as const,
            text: `:${parts.port}`,
            label: "Network Port",
            controller: "Server endpoint port",
            explanation:
              "Public login portals normally use default ports (80/443). Explicit non-standard ports are common on temporary or rogue servers.",
            tone: "border-caution text-caution",
          },
        ]
      : []),
    ...(parts.path
      ? [
          {
            key: "path" as const,
            text: parts.path,
            label: "URL Path",
            controller: "Controlled freely by server",
            explanation:
              "Folder names like '/login' or '/apple/verify' are chosen freely by whoever runs the server and do not prove affiliation with any brand.",
            tone: "border-border-strong text-muted",
          },
        ]
      : []),
    ...(parts.query
      ? [
          {
            key: "query" as const,
            text: `?${parts.query}`,
            label: "Query Parameters",
            controller: "Parameters passed to server",
            explanation:
              "Query parameters can carry tracking tokens, pre-filled email addresses, or open-redirect targets.",
            tone: "border-border-strong text-muted",
          },
        ]
      : []),
  ];

  const active =
    segments.find((s) => s.key === selectedKey) ??
    segments.find((s) => s.key === "domain") ??
    segments[0];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-base font-semibold text-ink">
          Interactive URL Anatomy
        </h3>
        <span className="text-xs text-muted">
          Click any segment below to inspect who controls it
        </span>
      </div>

      <div
        className="bg-subtle border border-border rounded-lg p-4 overflow-x-auto"
        aria-label="Interactive URL breakdown"
      >
        <div className="font-mono text-base sm:text-lg leading-relaxed flex flex-wrap items-baseline gap-y-2">
          {segments.map((seg) => {
            const isSelected = active.key === seg.key;
            return (
              <button
                key={seg.key}
                type="button"
                onClick={() => setSelectedKey(seg.key)}
                className={`text-left px-1.5 py-1 rounded transition-colors border-b-2 break-all ${
                  seg.tone
                } ${
                  isSelected
                    ? "bg-surface ring-1 ring-brand/30"
                    : "hover:bg-surface/60"
                }`}
              >
                {seg.text}
              </button>
            );
          })}
        </div>
      </div>

      <div className="bg-subtle/60 border border-border rounded-lg p-4 space-y-1.5">
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
          <span className="font-semibold text-ink">{active.label}</span>
          <span aria-hidden="true">·</span>
          <span>{active.controller}</span>
        </div>
        <p className="font-mono text-sm text-ink break-all">{active.text}</p>
        <p className="text-sm text-muted leading-relaxed">{active.explanation}</p>
      </div>
    </div>
  );
}

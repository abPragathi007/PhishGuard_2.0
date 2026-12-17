import { settings } from "./config.ts";
import type { FeatureExtractionResult, Features } from "./features.ts";

export type Verdict = "legitimate" | "suspicious" | "indeterminate";

export interface FeatureContribution {
  id: string;
  label: string;
  value: string;
  contribution: number;
  impact: "increases_risk" | "reduces_risk" | "neutral";
}

class ModelService {
  readonly loaded = true;
  readonly version = "lexical-v2";
  readonly baseIntercept = -2.6;

  explainExtraction(extraction: FeatureExtractionResult): {
    probability: number;
    score: number;
    contributions: FeatureContribution[];
  } {
    const f = extraction.features;
    const rawItems: Array<{
      id: string;
      label: string;
      value: string;
      contribution: number;
    }> = [
      {
        id: "uses_https",
        label: f.uses_https ? "Uses HTTPS scheme" : "Missing HTTPS (plain HTTP)",
        value: f.uses_https ? "HTTPS" : "HTTP",
        contribution: f.uses_https ? -0.65 : 1.05,
      },
      {
        id: "trusted_domain",
        label: "Established primary domain",
        value: extraction.isTrustedDomain ? "Verified list" : "Unlisted",
        contribution:
          extraction.isTrustedDomain &&
          !f.has_at_symbol &&
          !f.has_ip_host &&
          !extraction.hasOpenRedirect &&
          extraction.homoglyphWarnings.length === 0
            ? -1.6
            : 0,
      },
      {
        id: "brand_impersonation",
        label: "Brand impersonation in host or path",
        value: extraction.brandImpersonation ? "Detected" : "None",
        contribution: extraction.brandImpersonation ? 3.2 : 0,
      },
      {
        id: "homoglyph",
        label: "Typosquatting or Punycode lookalike",
        value:
          extraction.homoglyphWarnings.length > 0 || extraction.typosquatTarget
            ? "Detected"
            : "None",
        contribution:
          extraction.homoglyphWarnings.length > 0 || extraction.typosquatTarget
            ? 4.2
            : 0,
      },
      {
        id: "has_ip_host",
        label: "Raw IPv4 address as host",
        value: f.has_ip_host ? "Yes" : "No",
        contribution: 3.1 * f.has_ip_host,
      },
      {
        id: "has_at_symbol",
        label: "Userinfo @ symbol in authority",
        value: f.has_at_symbol ? "Present" : "None",
        contribution: 3.2 * f.has_at_symbol,
      },
      {
        id: "risky_tld",
        label: "High-abuse TLD suffix",
        value: extraction.riskyTld ? `.${extraction.riskyTld}` : "Standard",
        contribution: extraction.riskyTld ? 1.45 : 0,
      },
      {
        id: "num_subdomains",
        label: "Non-standard subdomain depth",
        value: `${extraction.nonStandardSubdomainCount}`,
        contribution:
          0.75 * Math.min(extraction.nonStandardSubdomainCount, 4),
      },
      {
        id: "suspicious_keyword_count",
        label: "Account & security keywords",
        value: `${f.suspicious_keyword_count}`,
        contribution:
          extraction.isTrustedDomain && f.suspicious_keyword_count <= 2
            ? 0
            : f.suspicious_keyword_count === 1
              ? 0.4
              : 0.7 * Math.min(f.suspicious_keyword_count, 4),
      },
      {
        id: "num_hyphens",
        label: "Excessive domain hyphens",
        value: `${f.num_hyphens}`,
        contribution:
          f.num_hyphens >= 2 ? 0.35 * Math.min(f.num_hyphens - 1, 5) : 0,
      },
      {
        id: "url_length",
        label: "URL length over 65 chars",
        value: `${f.url_length} chars`,
        contribution:
          extraction.isTrustedDomain
            ? 0
            : 0.015 * Math.max(f.url_length - 65, 0),
      },
      {
        id: "has_port",
        label: "Explicit port number",
        value: f.has_port ? "Yes" : "None",
        contribution: 1.4 * f.has_port,
      },
      {
        id: "open_redirect_or_shortener",
        label: "Open redirect, shortener, or suspicious path",
        value: extraction.hasOpenRedirect
          ? "Redirect param"
          : extraction.isShortener
            ? "Shortener"
            : extraction.hasSuspiciousExtension
              ? "Suspicious file"
              : extraction.excessiveEncoding
                ? "Encoded path"
                : "None",
        contribution:
          (extraction.hasOpenRedirect ? 1.85 : 0) +
          (extraction.isShortener ? 2.4 : 0) +
          (extraction.hasSuspiciousExtension ? 1.8 : 0) +
          (extraction.excessiveEncoding ? 1.2 : 0),
      },
    ];

    const contributions: FeatureContribution[] = rawItems.map((item) => {
      const rounded = Math.round(item.contribution * 1000) / 1000;
      return {
        ...item,
        contribution: rounded,
        impact:
          rounded > 0
            ? "increases_risk"
            : rounded < 0
              ? "reduces_risk"
              : "neutral",
      };
    });

    const score =
      this.baseIntercept +
      rawItems.reduce((acc, item) => acc + item.contribution, 0);
    const probability = 1 / (1 + Math.exp(-score));

    return {
      probability,
      score: Math.round(score * 1000) / 1000,
      contributions,
    };
  }

  phishingProbability(features: Features): number {
    let score = -2.4;
    score += 1.8 * features.has_ip_host;
    score += 1.2 * features.has_at_symbol;
    score += 0.35 * Math.min(features.num_subdomains, 4);
    score += 0.35 * Math.min(features.suspicious_keyword_count, 4);
    score += 0.18 * Math.min(features.num_hyphens, 6);
    score += 0.01 * Math.max(features.url_length - 50, 0);
    score += 0.8 * features.has_port;
    score += 0.9 * (1 - features.uses_https);
    score -= 0.6 * features.uses_https;
    return 1 / (1 + Math.exp(-score));
  }

  toVerdict(p: number): Verdict {
    if (p >= settings.phishingThreshold) return "suspicious";
    if (p <= settings.legitimateThreshold) return "legitimate";
    return "indeterminate";
  }

  toConfidence(p: number, verdict: Verdict): number {
    if (verdict === "legitimate") {
      return Math.round((1 - p) * 1000) / 10;
    }
    if (verdict === "suspicious") {
      return Math.round(p * 1000) / 10;
    }
    return Math.round((1 - Math.abs(p - 0.5) * 2) * 1000) / 10;
  }
}

export const modelService = new ModelService();

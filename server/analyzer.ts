import { extractDetailedFeatures } from "./features.ts";
import { modelService } from "./modelService.ts";
import { buildSignals } from "./signals.ts";
import { normalizeAndParse } from "./urlValidation.ts";

export const DISCLAIMER =
  "This is an automated estimate based on the URL text, not a guarantee. " +
  "A result of 'likely legitimate' does not mean a site is safe.";

export interface UrlReport {
  id: string;
  url: string;
  verdict: string;
  reason: string;
  note: string;
  created_at: string;
}

export const inMemoryReports: UrlReport[] = [];

export function defangUrl(
  normalized: string,
  scheme: string,
  hostname: string
): string {
  const safeScheme = scheme.replace(/^http/i, "hxxp");
  const withoutScheme = normalized.slice(normalized.indexOf("://") + 3);
  const defangedHost = hostname.replaceAll(".", "[.]");
  const replaced = withoutScheme.replace(hostname, defangedHost);
  return `${safeScheme}://${replaced}`;
}

export function analyzeSingleUrl(rawUrl: string) {
  const parsed = normalizeAndParse(rawUrl);
  const extraction = extractDetailedFeatures(rawUrl);
  const explained = modelService.explainExtraction(extraction);
  const verdict = modelService.toVerdict(explained.probability);

  return {
    url: rawUrl,
    normalized_url: parsed.normalized,
    defanged_url: defangUrl(parsed.normalized, parsed.scheme, parsed.hostname),
    verdict,
    verdict_confidence: modelService.toConfidence(explained.probability, verdict),
    phishing_probability: Math.round(explained.probability * 10000) / 10000,
    log_odds_score: explained.score,
    base_intercept: modelService.baseIntercept,
    model_version: modelService.version,
    parts: {
      scheme: parsed.scheme,
      subdomain: parsed.subdomain,
      domain: parsed.domain,
      suffix: parsed.suffix,
      port: parsed.port,
      path: parsed.path,
      query: parsed.query,
    },
    features: extraction.features,
    matched_keywords: extraction.matchedKeywords,
    homoglyph_warnings: extraction.homoglyphWarnings,
    brand_impersonation: extraction.brandImpersonation,
    contributions: explained.contributions,
    signals: buildSignals(extraction),
    disclaimer: DISCLAIMER,
  };
}

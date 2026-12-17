import type { FeatureExtractionResult } from "./features.ts";

export interface Signal {
  id: string;
  label: string;
  detail: string;
  severity: "info" | "caution" | "warning";
}

export function buildSignals(result: FeatureExtractionResult): Signal[] {
  const {
    features: f,
    matchedKeywords,
    homoglyphWarnings,
    brandImpersonation,
    riskyTld,
    hasOpenRedirect,
    isShortener,
    isTrustedDomain,
    hasSuspiciousExtension,
    excessiveEncoding,
  } = result;
  const out: Signal[] = [];

  if (f.has_ip_host) {
    out.push({
      id: "ip_host",
      label: "Uses an IP address instead of a domain name",
      detail: "Legitimate consumer services rarely route users to a raw IPv4 address.",
      severity: "warning",
    });
  }
  if (f.has_at_symbol) {
    out.push({
      id: "at_symbol",
      label: "Contains an @ symbol before the host",
      detail: "Text before @ is treated as userinfo by browsers and can disguise the true destination.",
      severity: "warning",
    });
  }
  if (brandImpersonation) {
    out.push({
      id: "brand_impersonation",
      label: "Brand name placed outside its primary domain",
      detail: brandImpersonation,
      severity: "warning",
    });
  }
  if (homoglyphWarnings.length > 0) {
    out.push({
      id: "homoglyph",
      label: "Lookalike characters, typosquatting, or Punycode detected",
      detail: homoglyphWarnings[0],
      severity: "warning",
    });
  }
  if (riskyTld) {
    out.push({
      id: "risky_tld",
      label: `High-abuse top-level domain (.${riskyTld})`,
      detail: `The .${riskyTld} suffix appears disproportionately in disposable and phishing campaigns.`,
      severity: "caution",
    });
  }
  if (hasOpenRedirect) {
    out.push({
      id: "open_redirect",
      label: "Embedded redirect URL inside query parameters",
      detail: "Query parameters contain another http/https link, a pattern used in open-redirect lures.",
      severity: "caution",
    });
  }
  if (isShortener) {
    out.push({
      id: "url_shortener",
      label: "Uses a URL shortening service",
      detail: "Shortened links hide the final destination domain until followed.",
      severity: "caution",
    });
  }
  if (hasSuspiciousExtension) {
    out.push({
      id: "suspicious_ext",
      label: "Points to an executable, archive, or standalone HTML payload",
      detail: "Direct download or standalone HTML paths are commonly used for credential lures and malware.",
      severity: "warning",
    });
  }
  if (excessiveEncoding) {
    out.push({
      id: "excessive_encoding",
      label: "Heavy percent-encoding or double-slash path obfuscation",
      detail: "Obfuscated characters can conceal keywords or redirect destinations.",
      severity: "caution",
    });
  }
  if (f.num_subdomains >= 3) {
    out.push({
      id: "many_subdomains",
      label: `${Math.trunc(f.num_subdomains)} subdomain levels`,
      detail: "Deep subdomain chains push the real registered domain out of view.",
      severity: "caution",
    });
  }
  if (f.suspicious_keyword_count >= 2) {
    out.push({
      id: "keywords",
      label: `Account-sensitive keywords (${matchedKeywords.slice(0, 4).join(", ")})`,
      detail: "Words like login, verify, or billing frequently appear in credential-harvesting URLs.",
      severity: isTrustedDomain ? "info" : "caution",
    });
  } else if (f.suspicious_keyword_count === 1) {
    out.push({
      id: "keyword_single",
      label: `Contains account keyword "${matchedKeywords[0]}"`,
      detail: "Common on both legitimate sign-in pages and phishing links; check the registered domain carefully.",
      severity: "info",
    });
  }
  if (f.url_length > 75) {
    out.push({
      id: "long_url",
      label: `Long URL (${Math.trunc(f.url_length)} characters)`,
      detail: "Overly long URLs can bury the destination domain or hide encoded redirect parameters.",
      severity: isTrustedDomain ? "info" : "caution",
    });
  }
  if (f.num_hyphens >= 3) {
    out.push({
      id: "hyphens",
      label: `High hyphen count (${Math.trunc(f.num_hyphens)})`,
      detail: "Hyphen-heavy addresses often imitate multi-word brand or support portals.",
      severity: "caution",
    });
  }
  if (f.has_port) {
    out.push({
      id: "port",
      label: "Uses an explicit port number",
      detail: "Non-standard ports are unusual for ordinary public websites and login portals.",
      severity: "caution",
    });
  }
  if (f.host_entropy >= 3.9 && !isTrustedDomain) {
    out.push({
      id: "high_entropy",
      label: `High hostname randomness (entropy ${f.host_entropy})`,
      detail: "Algorithmically generated or randomized hostnames have higher character entropy.",
      severity: "caution",
    });
  }
  if (isTrustedDomain && !f.has_at_symbol && !f.has_ip_host && homoglyphWarnings.length === 0) {
    out.push({
      id: "trusted_domain",
      label: "Recognized primary domain",
      detail: "Registered domain matches a well-known legitimate root domain (still verify the page itself wasn't compromised).",
      severity: "info",
    });
  }
  if (f.uses_https) {
    out.push({
      id: "https",
      label: "Uses HTTPS",
      detail:
        "HTTPS only means traffic is encrypted in transit. Many phishing sites use valid HTTPS certificates, so this does not prove safety.",
      severity: "info",
    });
  } else {
    out.push({
      id: "no_https",
      label: "Does not use HTTPS",
      detail: "The connection is unencrypted HTTP; never enter credentials or payment details.",
      severity: "caution",
    });
  }

  return out;
}

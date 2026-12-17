import { normalizeAndParse } from "./urlValidation.ts";

export const SUSPICIOUS_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "update",
  "secure",
  "account",
  "banking",
  "confirm",
  "password",
  "wallet",
  "support",
  "billing",
  "suspend",
  "credential",
  "unlock",
  "webscr",
  "recover",
  "authenticate",
] as const;

export const FEATURE_NAMES = [
  "url_length",
  "hostname_length",
  "path_length",
  "query_length",
  "num_dots",
  "num_hyphens",
  "num_underscores",
  "num_digits",
  "digit_ratio",
  "num_special_chars",
  "num_subdomains",
  "has_ip_host",
  "has_at_symbol",
  "uses_https",
  "has_port",
  "suspicious_keyword_count",
  "host_entropy",
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];
export type Features = Record<FeatureName, number>;

export interface FeatureExtractionResult {
  features: Features;
  matchedKeywords: string[];
  homoglyphWarnings: string[];
  brandImpersonation: string | null;
  typosquatTarget: string | null;
  riskyTld: string | null;
  hasOpenRedirect: boolean;
  isShortener: boolean;
  isTrustedDomain: boolean;
  hasSuspiciousExtension: boolean;
  excessiveEncoding: boolean;
  nonStandardSubdomainCount: number;
}

const TARGET_BRANDS = [
  "paypal",
  "microsoft",
  "apple",
  "google",
  "amazon",
  "netflix",
  "chase",
  "wellsfargo",
  "bankofamerica",
  "coinbase",
  "binance",
  "github",
  "dropbox",
  "dhl",
  "fedex",
  "usps",
  "irs",
  "stripe",
  "facebook",
  "instagram",
  "linkedin",
  "whatsapp",
  "netflix",
  "outlook",
  "icloud",
  "steam",
  "discord",
  "adobe",
] as const;

const TRUSTED_REGISTERED_DOMAINS = new Set<string>([
  "google.com",
  "youtube.com",
  "gmail.com",
  "github.com",
  "githubusercontent.com",
  "microsoft.com",
  "microsoftonline.com",
  "live.com",
  "office.com",
  "apple.com",
  "icloud.com",
  "amazon.com",
  "aws.amazon.com",
  "paypal.com",
  "netflix.com",
  "wikipedia.org",
  "wikimedia.org",
  "python.org",
  "nodejs.org",
  "npmjs.com",
  "mozilla.org",
  "stackoverflow.com",
  "cloudflare.com",
  "stripe.com",
  "openai.com",
  "linkedin.com",
  "instagram.com",
  "facebook.com",
  "twitter.com",
  "x.com",
  "reddit.com",
  "chase.com",
  "bankofamerica.com",
  "wellsfargo.com",
  "coinbase.com",
  "binance.com",
  "dropbox.com",
  "zoom.us",
  "slack.com",
  "adobe.com",
  "discord.com",
  "nytimes.com",
  "bbc.com",
  "bbc.co.uk",
  "mit.edu",
  "stanford.edu",
  "harvard.edu",
  "example.com",
  "example.org",
  "example.edu",
]);

const BENIGN_SUBDOMAINS = new Set<string>([
  "www",
  "docs",
  "en",
  "m",
  "app",
  "mail",
  "blog",
  "shop",
  "news",
  "help",
  "support",
  "accounts",
  "login",
  "portal",
  "status",
  "api",
  "cdn",
  "developer",
  "developers",
]);

const RISKY_TLDS = new Set<string>([
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "xyz",
  "top",
  "click",
  "loan",
  "work",
  "zip",
  "mov",
  "cam",
  "cfd",
  "sbs",
  "icu",
  "buzz",
  "rest",
  "fit",
  "quest",
  "monster",
  "pw",
  "cc",
  "su",
  "ru",
  "cn",
  "vip",
]);

const URL_SHORTENERS = new Set<string>([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "ow.ly",
  "is.gd",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
  "rebrand.ly",
  "tiny.cc",
  "buff.ly",
  "goo.gl",
]);

const LOOKALIKE_PATTERNS: Array<{ pattern: RegExp; brand: string }> = [
  { pattern: /paypa[1l]/i, brand: "paypal" },
  { pattern: /g[0o]{2}gle/i, brand: "google" },
  { pattern: /micr[0o]s[0o]ft/i, brand: "microsoft" },
  { pattern: /app[1l]e/i, brand: "apple" },
  { pattern: /arnazon|amaz[0o]n/i, brand: "amazon" },
  { pattern: /netf[1l]ix/i, brand: "netflix" },
  { pattern: /faceb[0o]{2}k/i, brand: "facebook" },
  { pattern: /c[0o]inbase/i, brand: "coinbase" },
  { pattern: /[1l]inked[1l]n/i, brand: "linkedin" },
  { pattern: /[1l]nstagram/i, brand: "instagram" },
  { pattern: /we[1l]{2}sfarg[0o]/i, brand: "wellsfargo" },
];

const IPV4_REGEX = /^\d{1,3}(\.\d{1,3}){3}$/;
const SUSPICIOUS_EXT_REGEX = /\.(exe|scr|bat|cmd|vbs|ps1|apk|iso|img|html?)(\?|$)/i;

function entropy(text: string): number {
  if (!text) return 0.0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  const n = text.length;
  let sum = 0;
  for (const v of counts.values()) {
    const p = v / n;
    sum -= p * Math.log2(p);
  }
  return sum;
}

function countChar(str: string, ch: string): number {
  let count = 0;
  for (let i = 0; i < str.length; i++) {
    if (str[i] === ch) count++;
  }
  return count;
}

function editDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 99;
  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[a.length][b.length];
}

export function extractDetailedFeatures(url: string): FeatureExtractionResult {
  const p = normalizeAndParse(url);
  const full = p.normalized;

  let digits = 0;
  let specialChars = 0;
  for (let i = 0; i < full.length; i++) {
    const ch = full[i];
    if (ch >= "0" && ch <= "9") {
      digits++;
    } else if (!((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z"))) {
      specialChars++;
    }
  }

  const lowered = full.toLowerCase();
  const matchedKeywords: string[] = [];
  for (const kw of SUSPICIOUS_KEYWORDS) {
    if (lowered.includes(kw)) {
      matchedKeywords.push(kw);
    }
  }

  const subParts = p.subdomain
    ? p.subdomain.split(".").filter(Boolean)
    : [];
  const numSubdomains = subParts.length;
  const rawNonStandard = subParts.filter(
    (part) => !BENIGN_SUBDOMAINS.has(part.toLowerCase())
  ).length;
  const nonStandardSubdomainCount =
    numSubdomains >= 3
      ? Math.max(rawNonStandard, numSubdomains - 1)
      : rawNonStandard;

  const registeredDomain = p.suffix ? `${p.domain}.${p.suffix}` : p.domain;
  const isTrustedDomain =
    TRUSTED_REGISTERED_DOMAINS.has(registeredDomain) ||
    p.suffix === "gov" ||
    p.suffix === "gov.uk" ||
    p.suffix === "edu";

  const isShortener = URL_SHORTENERS.has(registeredDomain);
  const riskyTld = RISKY_TLDS.has(p.suffix.toLowerCase()) ? p.suffix : null;

  const homoglyphWarnings: string[] = [];
  if (p.hostname.includes("xn--")) {
    homoglyphWarnings.push(
      "Uses Punycode (xn--) internationalized domain encoding, which can mask visually similar Unicode characters."
    );
  }
  if (/[^\x00-\x7F]/.test(p.hostname)) {
    homoglyphWarnings.push(
      "Hostname contains non-ASCII characters that may imitate Latin letters."
    );
  }

  const domainLower = p.domain.toLowerCase();
  if (!isTrustedDomain) {
    for (const { pattern, brand } of LOOKALIKE_PATTERNS) {
      if (pattern.test(domainLower) && !domainLower.includes(brand)) {
        homoglyphWarnings.push(
          `Domain "${p.domain}" uses character substitution resembling "${brand}".`
        );
      }
    }
  }

  let typosquatTarget: string | null = null;
  if (!isTrustedDomain) {
    const candidates = [domainLower, ...domainLower.split("-")].filter(
      (t) => t.length >= 5
    );
    outer: for (const candidate of candidates) {
      for (const brand of TARGET_BRANDS) {
        if (brand.length < 5 || candidate === brand) continue;
        const dist = editDistance(candidate, brand);
        if (dist === 1 || (brand.length >= 7 && dist === 2)) {
          typosquatTarget = brand;
          if (homoglyphWarnings.length === 0) {
            homoglyphWarnings.push(
              `Registered domain "${p.domain}" differs by only ${dist} character(s) from "${brand}".`
            );
          }
          break outer;
        }
      }
    }
  }

  let brandImpersonation: string | null = null;
  const subLower = p.subdomain.toLowerCase();
  const pathLower = p.path.toLowerCase();

  if (!isTrustedDomain) {
    for (const brand of TARGET_BRANDS) {
      if (domainLower === brand) continue;
      if (subLower.includes(brand)) {
        brandImpersonation = `References "${brand}" in the subdomain while the registered domain is "${registeredDomain}".`;
        break;
      }
      if (domainLower.includes(brand) && domainLower !== brand) {
        brandImpersonation = `Combines "${brand}" with extra text inside the registered domain ("${registeredDomain}").`;
        break;
      }
      if (
        pathLower.includes(`/${brand}`) &&
        (matchedKeywords.length > 0 || numSubdomains >= 1)
      ) {
        brandImpersonation = `References "${brand}" in the URL path on an unrelated domain ("${registeredDomain}").`;
        break;
      }
    }
  }

  const queryLower = p.query.toLowerCase();
  const hasOpenRedirect =
    /(redirect|next|url|goto|return|dest|target|continue)=https?%3a|https?:\/\//i.test(
      queryLower
    );

  const percentCount = (full.match(/%[0-9a-f]{2}/gi) ?? []).length;
  const excessiveEncoding = percentCount >= 4 || p.path.includes("//");

  const hasSuspiciousExtension =
    !isTrustedDomain && SUSPICIOUS_EXT_REGEX.test(p.path);

  const features: Features = {
    url_length: full.length,
    hostname_length: p.hostname.length,
    path_length: p.path.length,
    query_length: p.query.length,
    num_dots: countChar(full, "."),
    num_hyphens: countChar(full, "-"),
    num_underscores: countChar(full, "_"),
    num_digits: digits,
    digit_ratio: full.length
      ? Math.round((digits / full.length) * 10000) / 10000
      : 0.0,
    num_special_chars: specialChars,
    num_subdomains: numSubdomains,
    has_ip_host: IPV4_REGEX.test(p.hostname) ? 1 : 0,
    has_at_symbol: p.netloc.includes("@") ? 1 : 0,
    uses_https: p.scheme === "https" ? 1 : 0,
    has_port: p.port !== null ? 1 : 0,
    suspicious_keyword_count: matchedKeywords.length,
    host_entropy: Math.round(entropy(p.hostname) * 10000) / 10000,
  };

  return {
    features,
    matchedKeywords,
    homoglyphWarnings,
    brandImpersonation,
    typosquatTarget,
    riskyTld,
    hasOpenRedirect,
    isShortener,
    isTrustedDomain,
    hasSuspiciousExtension,
    excessiveEncoding,
    nonStandardSubdomainCount,
  };
}

export function extractFeatures(url: string): Features {
  return extractDetailedFeatures(url).features;
}

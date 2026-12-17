export type Verdict = "legitimate" | "suspicious" | "indeterminate";

export interface URLParts {
  scheme: string;
  subdomain: string;
  domain: string;
  suffix: string;
  port: number | null;
  path: string;
  query: string;
}

export interface Signal {
  id: string;
  label: string;
  detail: string;
  severity: "info" | "caution" | "warning";
}

export interface FeatureContribution {
  id: string;
  label: string;
  value: string;
  contribution: number;
  impact: "increases_risk" | "reduces_risk" | "neutral";
}

export interface LexicalFeatures {
  url_length: number;
  hostname_length: number;
  path_length: number;
  query_length: number;
  num_dots: number;
  num_hyphens: number;
  num_underscores: number;
  num_digits: number;
  digit_ratio: number;
  num_special_chars: number;
  num_subdomains: number;
  has_ip_host: number;
  has_at_symbol: number;
  uses_https: number;
  has_port: number;
  suspicious_keyword_count: number;
  host_entropy: number;
}

export interface ScanResponse {
  url: string;
  normalized_url: string;
  defanged_url: string;
  verdict: Verdict;
  verdict_confidence: number;
  phishing_probability: number;
  log_odds_score: number;
  base_intercept: number;
  model_version: string;
  parts: URLParts;
  features: LexicalFeatures;
  matched_keywords: string[];
  homoglyph_warnings: string[];
  brand_impersonation: string | null;
  contributions: FeatureContribution[];
  signals: Signal[];
  disclaimer: string;
}

export interface BatchScanItem {
  url: string;
  result?: ScanResponse;
  error?: string;
}

export interface BatchScanResponse {
  results: BatchScanItem[];
}

export interface UrlReport {
  id: string;
  url: string;
  verdict: string;
  reason: string;
  note: string;
  created_at: string;
}

export interface Health {
  status: "ok";
  model_loaded: boolean;
  model_version: string | null;
}

export interface BenchmarkMetrics {
  total: number;
  legitimateCount: number;
  phishingCount: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  falsePositives: number;
  falseNegatives: number;
  misses: Array<{
    url: string;
    expected: string;
    predicted: string;
    probability: number;
  }>;
}

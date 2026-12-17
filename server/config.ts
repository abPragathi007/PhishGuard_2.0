export interface Settings {
  phishingThreshold: number;
  legitimateThreshold: number;
  rateLimitPerMinute: number;
  maxUrlLength: number;
}

function parseNumberEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
}

export const settings: Settings = {
  phishingThreshold: parseNumberEnv("PHISHING_THRESHOLD", 0.7),
  legitimateThreshold: parseNumberEnv("LEGITIMATE_THRESHOLD", 0.3),
  rateLimitPerMinute: parseNumberEnv("RATE_LIMIT_PER_MINUTE", 20),
  maxUrlLength: 2048,
};

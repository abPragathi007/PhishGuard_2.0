import { settings } from "../server/config.ts";

export interface VercelReq {
  method?: string;
  body?: unknown;
  headers?: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
}

export interface VercelRes {
  status: (code: number) => VercelRes;
  json: (payload: unknown) => void;
  setHeader: (name: string, value: string) => void;
}

const hits = new Map<string, number[]>();

export function parseJsonBody(req: VercelReq): Record<string, unknown> {
  if (req.body && typeof req.body === "object" && !Array.isArray(req.body)) {
    return req.body as Record<string, unknown>;
  }
  if (typeof req.body === "string") {
    try {
      const parsed = JSON.parse(req.body);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return {};
    }
  }
  return {};
}

export function checkVercelRateLimit(req: VercelReq, res: VercelRes): boolean {
  const forwarded = req.headers?.["x-forwarded-for"];
  const ip =
    (typeof forwarded === "string"
      ? forwarded.split(",")[0]?.trim()
      : Array.isArray(forwarded)
        ? forwarded[0]
        : undefined) ||
    req.socket?.remoteAddress ||
    "unknown";

  const now = Date.now();
  const windowMs = 60_000;
  const timestamps = (hits.get(ip) ?? []).filter((t) => now - t <= windowMs);

  if (timestamps.length >= settings.rateLimitPerMinute) {
    hits.set(ip, timestamps);
    res.status(429).json({
      detail: "Too many scans. Wait a minute and try again.",
    });
    return false;
  }

  timestamps.push(now);
  hits.set(ip, timestamps);
  return true;
}

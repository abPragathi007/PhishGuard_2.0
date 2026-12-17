import type { NextFunction, Request, Response } from "express";
import { settings } from "./config.ts";

const hits = new Map<string, number[]>();

export function checkRateLimit(req: Request, res: Response, next: NextFunction): void {
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  const now = Date.now();
  const windowMs = 60_000;
  const timestamps = (hits.get(ip) ?? []).filter((t) => now - t <= windowMs);

  if (timestamps.length >= settings.rateLimitPerMinute) {
    hits.set(ip, timestamps);
    res.status(429).json({
      detail: "Too many scans. Wait a minute and try again.",
    });
    return;
  }

  timestamps.push(now);
  hits.set(ip, timestamps);
  next();
}

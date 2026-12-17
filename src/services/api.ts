import type {
  BatchScanResponse,
  BenchmarkMetrics,
  Health,
  ScanResponse,
  UrlReport,
} from "../types/scan";

const rawBase = (import.meta.env.VITE_API_BASE_URL ?? "").trim();
const BASE = rawBase === "/" ? "" : rawBase.replace(/\/+$/, "");

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      headers: { "Content-Type": "application/json" },
      ...init,
    });
  } catch {
    throw new ApiError(
      "Can't reach the PhishGuard server. Check that the backend is running.",
      0
    );
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status}).`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* keep default */
    }
    throw new ApiError(detail, res.status);
  }
  return res.json() as Promise<T>;
}

export const getHealth = () => request<Health>("/api/health");

export const scanUrl = (url: string) =>
  request<ScanResponse>("/api/scan", {
    method: "POST",
    body: JSON.stringify({ url }),
  });

export const scanBatch = (urls: string[]) =>
  request<BatchScanResponse>("/api/scan/batch", {
    method: "POST",
    body: JSON.stringify({ urls }),
  });

export const submitReport = (payload: {
  url: string;
  verdict: string;
  reason: string;
  note: string;
}) =>
  request<{ report: UrlReport }>("/api/reports", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const getReports = () =>
  request<{ reports: UrlReport[] }>("/api/reports");

export const getBenchmark = () => request<BenchmarkMetrics>("/api/benchmark");

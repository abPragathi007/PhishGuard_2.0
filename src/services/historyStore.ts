import type { ScanResponse } from "../types/scan";
import type { ScanRecord } from "./supabase";

export const LOCAL_HISTORY_KEY = "phishguard_scan_history";

export interface LocalScanRecord extends ScanRecord {
  registered_domain?: string;
  signal_ids?: string[];
  signal_labels?: string[];
}

export function toLocalScanRecord(scan: ScanResponse): LocalScanRecord {
  const registered_domain = scan.parts.suffix
    ? `${scan.parts.domain}.${scan.parts.suffix}`
    : scan.parts.domain;

  return {
    url: scan.url,
    normalized_url: scan.normalized_url,
    verdict: scan.verdict,
    phishing_probability: scan.phishing_probability,
    model_version: scan.model_version,
    created_at: new Date().toISOString(),
    registered_domain,
    signal_ids: scan.signals.map((s) => s.id),
    signal_labels: scan.signals.map((s) => s.label),
  };
}

export function readLocalHistory(): LocalScanRecord[] {
  const raw = localStorage.getItem(LOCAL_HISTORY_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as LocalScanRecord[]) : [];
  } catch {
    return [];
  }
}

export function appendLocalHistory(records: LocalScanRecord[]): void {
  if (records.length === 0) return;
  const existing = readLocalHistory();
  const next = [...records, ...existing].slice(0, 300);
  localStorage.setItem(LOCAL_HISTORY_KEY, JSON.stringify(next));
}

export function clearLocalHistory(): void {
  localStorage.removeItem(LOCAL_HISTORY_KEY);
}

export function extractDomainFromUrl(rawUrl: string): string {
  try {
    const normalized = rawUrl.includes("://") ? rawUrl : `http://${rawUrl}`;
    const u = new URL(normalized);
    return u.hostname.replace(/^www\./, "");
  } catch {
    return rawUrl;
  }
}

export function defangSimple(raw: string): string {
  return raw
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

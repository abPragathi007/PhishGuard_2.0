import { inMemoryReports, type UrlReport } from "../server/analyzer.ts";
import { settings } from "../server/config.ts";
import {
  checkVercelRateLimit,
  parseJsonBody,
  type VercelReq,
  type VercelRes,
} from "./_utils.ts";

export default function handler(req: VercelReq, res: VercelRes) {
  if (req.method === "GET") {
    res.status(200).json({ reports: inMemoryReports.slice(0, 50) });
    return;
  }

  if (req.method === "POST") {
    if (!checkVercelRateLimit(req, res)) return;
    const body = parseJsonBody(req);
    const { url, verdict, reason, note } = body;

    if (typeof url !== "string" || !url.trim()) {
      res.status(422).json({ detail: "URL is required for a report." });
      return;
    }

    const cleanReason =
      typeof reason === "string" && reason.trim()
        ? reason.trim().slice(0, 80)
        : "User feedback";
    const cleanNote =
      typeof note === "string" ? note.trim().slice(0, 1000) : "";

    const report: UrlReport = {
      id: `rep_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      url: url.trim().slice(0, settings.maxUrlLength),
      verdict: typeof verdict === "string" ? verdict : "unknown",
      reason: cleanReason,
      note: cleanNote,
      created_at: new Date().toISOString(),
    };
    inMemoryReports.unshift(report);
    if (inMemoryReports.length > 100) {
      inMemoryReports.pop();
    }
    res.status(201).json({ report });
    return;
  }

  res.setHeader("Allow", "GET, POST");
  res.status(405).json({ detail: "Method not allowed." });
}

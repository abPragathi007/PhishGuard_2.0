import "dotenv/config";
import express from "express";
import path from "path";
import { fileURLToPath } from "url";
import { runBenchmark } from "./server/benchmark.ts";
import { settings } from "./server/config.ts";
import { extractDetailedFeatures } from "./server/features.ts";
import { modelService } from "./server/modelService.ts";
import { checkRateLimit } from "./server/rateLimit.ts";
import { buildSignals } from "./server/signals.ts";
import { InvalidURL, normalizeAndParse } from "./server/urlValidation.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DISCLAIMER =
  "This is an automated estimate based on the URL text, not a guarantee. " +
  "A result of 'likely legitimate' does not mean a site is safe.";

interface UrlReport {
  id: string;
  url: string;
  verdict: string;
  reason: string;
  note: string;
  created_at: string;
}

const inMemoryReports: UrlReport[] = [];

function defangUrl(normalized: string, scheme: string, hostname: string): string {
  const safeScheme = scheme.replace(/^http/i, "hxxp");
  const withoutScheme = normalized.slice(normalized.indexOf("://") + 3);
  const defangedHost = hostname.replaceAll(".", "[.]");
  const replaced = withoutScheme.replace(hostname, defangedHost);
  return `${safeScheme}://${replaced}`;
}

function analyzeSingleUrl(rawUrl: string) {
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

async function startServer() {
  const app = express();
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "64kb" }));

  app.get("/api/health", (_req, res) => {
    res.json({
      status: "ok",
      model_loaded: modelService.loaded,
      model_version: modelService.version,
    });
  });

  app.get("/api/benchmark", (_req, res) => {
    res.json(runBenchmark());
  });

  app.post("/api/scan", checkRateLimit, (req, res) => {
    const rawUrl = req.body?.url;
    if (typeof rawUrl !== "string") {
      res.status(422).json({ detail: "Enter a URL to scan." });
      return;
    }
    if (rawUrl.length > settings.maxUrlLength) {
      res.status(422).json({
        detail: `URL is too long (max ${settings.maxUrlLength} characters).`,
      });
      return;
    }

    try {
      res.json(analyzeSingleUrl(rawUrl));
    } catch (err) {
      if (err instanceof InvalidURL) {
        res.status(422).json({ detail: err.message });
        return;
      }
      res.status(422).json({ detail: "That doesn't look like a valid URL." });
    }
  });

  app.post("/api/scan/batch", checkRateLimit, (req, res) => {
    const urls = req.body?.urls;
    if (!Array.isArray(urls) || urls.length === 0) {
      res.status(422).json({ detail: "Provide at least one URL to scan." });
      return;
    }
    if (urls.length > 20) {
      res.status(422).json({ detail: "Batch limit is 20 URLs per scan." });
      return;
    }

    const results = urls.map((item) => {
      if (typeof item !== "string") {
        return { url: String(item ?? ""), error: "Invalid URL entry." };
      }
      try {
        return { url: item, result: analyzeSingleUrl(item) };
      } catch (err) {
        return {
          url: item,
          error:
            err instanceof InvalidURL
              ? err.message
              : "That doesn't look like a valid URL.",
        };
      }
    });

    res.json({ results });
  });

  app.get("/api/reports", (_req, res) => {
    res.json({ reports: inMemoryReports.slice(0, 50) });
  });

  app.post("/api/reports", checkRateLimit, (req, res) => {
    const { url, verdict, reason, note } = req.body ?? {};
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
  });

  const isProd = process.env.NODE_ENV === "production";
  if (!isProd) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, "0.0.0.0", () => {
    console.log(`PhishGuard server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});

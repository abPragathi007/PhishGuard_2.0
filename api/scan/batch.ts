import { analyzeSingleUrl } from "../../server/analyzer.ts";
import { InvalidURL } from "../../server/urlValidation.ts";
import {
  checkVercelRateLimit,
  parseJsonBody,
  type VercelReq,
  type VercelRes,
} from "../_utils.ts";

export default function handler(req: VercelReq, res: VercelRes) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    res.status(405).json({ detail: "Method not allowed." });
    return;
  }
  if (!checkVercelRateLimit(req, res)) return;

  const body = parseJsonBody(req);
  const urls = body.urls;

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

  res.status(200).json({ results });
}

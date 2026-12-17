import { analyzeSingleUrl } from "../server/analyzer.ts";
import { settings } from "../server/config.ts";
import { InvalidURL } from "../server/urlValidation.ts";
import {
  checkVercelRateLimit,
  parseJsonBody,
  type VercelReq,
  type VercelRes,
} from "./_utils.ts";

export default function handler(req: VercelReq, res: VercelRes) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    res.status(405).json({ detail: "Method not allowed." });
    return;
  }
  if (!checkVercelRateLimit(req, res)) return;

  const body = parseJsonBody(req);
  const rawUrl = body.url;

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
    res.status(200).json(analyzeSingleUrl(rawUrl));
  } catch (err) {
    if (err instanceof InvalidURL) {
      res.status(422).json({ detail: err.message });
      return;
    }
    res.status(422).json({ detail: "That doesn't look like a valid URL." });
  }
}

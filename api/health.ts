import { modelService } from "../server/modelService.ts";
import type { VercelReq, VercelRes } from "./_utils.ts";

export default function handler(req: VercelReq, res: VercelRes) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    res.status(405).json({ detail: "Method not allowed." });
    return;
  }
  res.status(200).json({
    status: "ok",
    model_loaded: modelService.loaded,
    model_version: modelService.version,
  });
}

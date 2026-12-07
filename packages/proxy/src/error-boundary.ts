import type { NextFunction, Request, Response } from "express";
import { createLogger } from "./logger.js";
import { OAuthError } from "./oauth/oauth-error.js";

const log = createLogger("server");

// Centralized error boundary (§10): route handlers throw, Express 5 forwards
// rejected async handlers here automatically. Never leak internals.
export function errorBoundary(err: unknown, req: Request, res: Response, _next: NextFunction): void {
  // A deliberate protocol error: its code and description are meant for the caller.
  if (err instanceof OAuthError) {
    log.warn({ err, path: req.path }, "OAuth error response");
    if (res.headersSent) return;
    res.status(err.status).json({ error: err.error, ...(err.description ? { error_description: err.description } : {}) });
    return;
  }
  log.error({ err, path: req.path }, "Unhandled request error");
  if (res.headersSent) return;
  // body-parser (malformed JSON, oversized body, bad charset...) and other
  // http-errors carry a 4xx status: those are the client's fault, and the status
  // (413 too large, 415 bad charset...) is kept. Anything else
  // is ours; its details are logged above and never returned.
  const e = err as { status?: unknown; statusCode?: unknown } | null;
  const status = typeof e?.status === "number" ? e.status : typeof e?.statusCode === "number" ? e.statusCode : 0;
  if (status >= 400 && status <= 499) {
    res.status(status).json({ error: "invalid_request", error_description: "The request could not be processed" });
    return;
  }
  res.status(500).json({ error: "server_error", error_description: "An internal error occurred" });
}

import type { Request, Response } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const logs = vi.hoisted(() => ({ warn: vi.fn(), error: vi.fn() }));
vi.mock("./logger.js", () => {
  const log = { debug: vi.fn(), info: vi.fn(), error: logs.error, warn: logs.warn, child: () => log };
  return { createLogger: () => log };
});

import { errorBoundary } from "./error-boundary.js";
import { OAuthError } from "./oauth/oauth-error.js";

function fakeRes(headersSent = false) {
  const res = { headersSent, status: vi.fn(), json: vi.fn() };
  res.status.mockReturnValue(res);
  return res;
}

function run(err: unknown, res = fakeRes()) {
  errorBoundary(err, { path: "/p" } as Request, res as unknown as Response, vi.fn());
  return res;
}

beforeEach(() => {
  logs.warn.mockReset();
  logs.error.mockReset();
});

describe("errorBoundary", () => {
  it("answers an OAuthError with its status and code, and the description when there is one", () => {
    const err = new OAuthError("invalid_client", "Client could not be resolved");
    const res = run(err);
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: "invalid_client", error_description: "Client could not be resolved" });
    expect(logs.warn).toHaveBeenCalledWith({ err, path: "/p" }, expect.any(String));
    expect(logs.error).not.toHaveBeenCalled();
  });

  it("omits error_description when the OAuthError has none, and honours its status", () => {
    const res = run(new OAuthError("invalid_token", undefined, 401));
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: "invalid_token" });
  });

  it("answers an unexpected error with a generic 500 and logs it as err", () => {
    const err = new Error("secret");
    const res = run(err);
    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: "server_error", error_description: "An internal error occurred" });
    expect(logs.error).toHaveBeenCalledWith({ err, path: "/p" }, "Unhandled request error");
  });

  it("keeps a 4xx http-error status but answers invalid_request", () => {
    const res = run(Object.assign(new Error("too big"), { status: 413 }));
    expect(res.status).toHaveBeenCalledWith(413);
    expect(res.json).toHaveBeenCalledWith({ error: "invalid_request", error_description: "The request could not be processed" });
  });

  it("sends nothing once headers are out", () => {
    for (const err of [new OAuthError("invalid_client"), new Error("x")]) {
      const res = run(err, fakeRes(true));
      expect(res.status).not.toHaveBeenCalled();
      expect(res.json).not.toHaveBeenCalled();
    }
  });
});

import { describe, expect, it } from "vitest";
import { OAuthError } from "./oauth-error.js";

describe("OAuthError", () => {
  it("carries the code, description and status, defaulting to 400", () => {
    const err = new OAuthError("invalid_client", "nope");
    expect(err).toBeInstanceOf(Error);
    expect(err).toMatchObject({ name: "OAuthError", error: "invalid_client", description: "nope", status: 400 });
  });

  it("takes an explicit status and an optional description", () => {
    const err = new OAuthError("invalid_token", undefined, 401);
    expect(err.status).toBe(401);
    expect(err.description).toBeUndefined();
  });
});

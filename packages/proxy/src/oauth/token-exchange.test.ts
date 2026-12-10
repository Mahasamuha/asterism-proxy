import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Router } from "express";
import { CLIENT_ID, OTHER_RESOURCE, RESOURCE, clientRow, createPrismaMock, postForm, startRouterApp, type RouterApp } from "../test-helpers/oauth-harness.js";

vi.mock("../db.js", async () => ({ prisma: (await import("../test-helpers/oauth-harness.js")).createPrismaMock() }));
vi.mock("../resource-registry.js", async () => (await import("../test-helpers/oauth-harness.js")).fakeResourceRegistry());
vi.mock("./client-assertion.js", async () => ({
  authenticateClient: vi.fn(),
  authMethodOf: (await vi.importActual<typeof import("./client-assertion.js")>("./client-assertion.js")).authMethodOf,
}));
vi.mock("../identity/user-status.js", () => ({ isUserActive: vi.fn() }));
vi.mock("./exchange-policy.js", () => ({ findPolicy: vi.fn() }));
vi.mock("../crypto/refresh-token.js", () => ({ permittedScopes: vi.fn() }));
vi.mock("../metrics.js", () => ({ incrementCounter: vi.fn() }));
vi.mock("../crypto/access-token.js", () => ({ mintAccessToken: vi.fn(), UnregisteredResourceError: class UnregisteredResourceError extends Error {} }));
vi.mock("../crypto/signing-keys.js", () => ({
  verifyOwnAccessToken: vi.fn(),
  AccessTokenVerificationError: class AccessTokenVerificationError extends Error {},
}));

import { prisma } from "../db.js";
import { lookupResourceServer } from "../resource-registry.js";
import { authenticateClient } from "./client-assertion.js";
import { isUserActive } from "../identity/user-status.js";
import { findPolicy } from "./exchange-policy.js";
import { permittedScopes } from "../crypto/refresh-token.js";
import { incrementCounter } from "../metrics.js";
import { mintAccessToken, UnregisteredResourceError } from "../crypto/access-token.js";
import { AccessTokenVerificationError, verifyOwnAccessToken } from "../crypto/signing-keys.js";
import { OAuthError } from "./oauth-error.js";
import { bodyOf } from "../http-params.js";
import { ACCESS_TOKEN_TYPE, handleTokenExchangeGrant } from "./token-exchange.js";

const db = prisma as unknown as ReturnType<typeof createPrismaMock>;
const authenticate = vi.mocked(authenticateClient);
const active = vi.mocked(isUserActive);
const policy = vi.mocked(findPolicy);
const permitted = vi.mocked(permittedScopes);
const counter = vi.mocked(incrementCounter);
const mint = vi.mocked(mintAccessToken);
const verify = vi.mocked(verifyOwnAccessToken);
const m = (model: string, method: string) => db[model]![method]!;

const ACTOR_CLIENT = "https://module.example.test/client.json";
const ORIGINAL_CLIENT = CLIENT_ID;
const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
// The subject token is aimed at the module (OTHER_RESOURCE); the target is RESOURCE.
const SUBJECT_RESOURCE = OTHER_RESOURCE;
const TARGET = RESOURCE;

const nowSeconds = () => Math.floor(Date.now() / 1000);
const subjectClaims = (over: Record<string, unknown> = {}) => ({
  sub: "u1", client_id: ORIGINAL_CLIENT, aud: SUBJECT_RESOURCE, scope: "module", exp: nowSeconds() + 600, ...over,
});

let app: RouterApp;
beforeAll(async () => {
  const router = Router();
  router.post("/oauth/token", async (req, res) => handleTokenExchangeGrant(bodyOf(req), res));
  app = await startRouterApp(router);
});
afterAll(() => app.close());

// The registry mock hands out one mutable object; tests that change the target's registry state get it back here.
const targetServer = () => lookupResourceServer(TARGET)!;
const writeScope = () => targetServer().scopes.find((sc) => sc.name === "write")!;

beforeEach(() => {
  targetServer().releaseClaims = [];
  writeScope().shortLived = false;
  db.reset();
  authenticate.mockReset().mockResolvedValue(
    clientRow({ clientId: ACTOR_CLIENT, metadata: { token_endpoint_auth_method: "private_key_jwt", grant_types: [GRANT_TYPE] } }) as never,
  );
  verify.mockReset().mockResolvedValue(subjectClaims() as never);
  policy.mockReset().mockResolvedValue({ actorClientId: ACTOR_CLIENT, scopes: ["read", "write"] } as never);
  m("grant", "findUnique").mockResolvedValue({ id: "g1", revokedAt: null });
  active.mockReset().mockResolvedValue(true);
  m("grantDelegation", "findUnique").mockResolvedValue({ scopes: ["read", "write", "ops"], releasedClaims: [] });
  permitted.mockReset().mockImplementation(async (_r, _u, scopes) => scopes);
  // Echo the requested scopes, as mintAccessToken does for scopes the target declares.
  mint.mockReset().mockImplementation(async (p) => ({ accessToken: "exchanged.jwt", expiresIn: 300, scopes: p.scopes }));
  counter.mockReset();
});

const exchange = (over: Record<string, string | string[] | undefined> = {}) => {
  const fields: Record<string, string | string[]> = {
    grant_type: GRANT_TYPE, client_id: ACTOR_CLIENT, subject_token: "subject.jwt", subject_token_type: ACCESS_TOKEN_TYPE, resource: TARGET,
  };
  for (const [k, v] of Object.entries(over)) {
    if (v === undefined) delete fields[k];
    else fields[k] = v;
  }
  return postForm(app.baseUrl, "/oauth/token", fields);
};

async function expectRefused(r: Awaited<ReturnType<typeof exchange>>, error: string, description?: string) {
  expect(r.status).toBe(400);
  expect(r.json["error"]).toBe(error);
  if (description !== undefined) expect(r.json["error_description"]).toBe(description);
  expect(mint).not.toHaveBeenCalled();
  expect(counter).toHaveBeenCalledWith("token_exchange_total", { outcome: error });
}

describe("token exchange: parameters", () => {
  it.each([
    ["subject_token missing", { subject_token: undefined }],
    ["subject_token_type missing", { subject_token_type: undefined }],
    ["subject_token_type wrong", { subject_token_type: "urn:ietf:params:oauth:token-type:jwt" }],
    ["requested_token_type wrong", { requested_token_type: "urn:ietf:params:oauth:token-type:refresh_token" }],
    ["resource and audience both missing", { resource: undefined }],
    ["resource and audience differ", { audience: OTHER_RESOURCE }],
    ["resource repeated", { resource: [TARGET, TARGET] }],
    ["audience repeated", { resource: undefined, audience: [TARGET, TARGET] }],
    ["actor_token present", { actor_token: "x" }],
    ["actor_token_type present", { actor_token_type: ACCESS_TOKEN_TYPE }],
    ["client_id missing", { client_id: undefined }],
  ])("%s -> invalid_request", async (_n, over) => {
    await expectRefused(await exchange(over), "invalid_request");
    expect(authenticate).not.toHaveBeenCalled();
  });

  it("an unregistered target with an unauthenticated client -> invalid_client: registration is not probeable", async () => {
    authenticate.mockRejectedValue(new OAuthError("invalid_client", "Client could not be resolved"));
    await expectRefused(await exchange({ resource: "https://nowhere.example.test" }), "invalid_client");
    expect(authenticate).toHaveBeenCalled();
  });

  it("an unregistered target with an authenticated client -> invalid_target, described like a policy refusal", async () => {
    await expectRefused(await exchange({ resource: "https://nowhere.example.test" }), "invalid_target", "This client may not exchange for that resource");
    expect(verify).not.toHaveBeenCalled();
  });

  it("accepts audience in place of resource, and a matching pair", async () => {
    expect((await exchange({ resource: undefined, audience: TARGET })).status).toBe(200);
    expect((await exchange({ audience: TARGET })).status).toBe(200);
  });

  it("accepts requested_token_type access_token", async () => {
    expect((await exchange({ requested_token_type: ACCESS_TOKEN_TYPE })).status).toBe(200);
  });
});

describe("token exchange: client", () => {
  it("an unresolvable or unauthenticated client -> invalid_client, before the subject token is read", async () => {
    authenticate.mockRejectedValue(new OAuthError("invalid_client", "Client could not be resolved"));
    await expectRefused(await exchange(), "invalid_client");
    expect(verify).not.toHaveBeenCalled();
  });

  it("a public client -> unauthorized_client", async () => {
    authenticate.mockResolvedValue(clientRow({ clientId: ACTOR_CLIENT, metadata: { token_endpoint_auth_method: "none", grant_types: [GRANT_TYPE] } }) as never);
    await expectRefused(await exchange(), "unauthorized_client");
    expect(verify).not.toHaveBeenCalled();
  });

  it("a client without the token-exchange grant type -> unauthorized_client", async () => {
    authenticate.mockResolvedValue(clientRow({ clientId: ACTOR_CLIENT, metadata: { token_endpoint_auth_method: "private_key_jwt", grant_types: ["authorization_code"] } }) as never);
    await expectRefused(await exchange(), "unauthorized_client");
    expect(verify).not.toHaveBeenCalled();
  });
});

describe("token exchange: subject token", () => {
  it("a bad or expired subject token -> invalid_grant, without echoing why", async () => {
    verify.mockRejectedValue(new AccessTokenVerificationError("\"exp\" claim timestamp check failed"));
    const r = await exchange();
    await expectRefused(r, "invalid_grant", "subject_token is invalid or expired");
  });

  it("an unexpected verifier failure is not swallowed as invalid_grant", async () => {
    verify.mockRejectedValue(new Error("db down"));
    expect((await exchange()).status).toBe(500);
  });

  it("a subject that already carries act -> invalid_grant (no chains)", async () => {
    verify.mockResolvedValue(subjectClaims({ act: { sub: "someone" } }) as never);
    await expectRefused(await exchange(), "invalid_grant");
  });

  it("less than 30 seconds left -> invalid_grant 'subject token near expiry'", async () => {
    verify.mockResolvedValue(subjectClaims({ exp: nowSeconds() + 10 }) as never);
    await expectRefused(await exchange(), "invalid_grant", "subject token near expiry");
  });

  it("an already-expired exp (clock skew) is also near expiry", async () => {
    verify.mockResolvedValue(subjectClaims({ exp: nowSeconds() - 5 }) as never);
    await expectRefused(await exchange(), "invalid_grant", "subject token near expiry");
  });

  it("exactly 30 seconds left is accepted (the floor is exclusive of 30)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date(1_800_000_000_000));
      verify.mockResolvedValue(subjectClaims({ exp: 1_800_000_030 }) as never);
      expect((await exchange()).status).toBe(200);
      expect(mint).toHaveBeenCalledWith(expect.objectContaining({ maxTtlSeconds: 30 }));
      verify.mockResolvedValue(subjectClaims({ exp: 1_800_000_029 }) as never);
      expect((await exchange()).json["error_description"]).toBe("subject token near expiry");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("token exchange: policy, grant and consent", () => {
  it("no policy and the wrong actor are indistinguishable (invalid_target, same description)", async () => {
    policy.mockResolvedValue(null);
    const none = await exchange();
    await expectRefused(none, "invalid_target");
    policy.mockResolvedValue({ actorClientId: "https://other.example.test/client.json", scopes: ["read"] } as never);
    const wrong = await exchange();
    await expectRefused(wrong, "invalid_target");
    expect(wrong.json).toEqual(none.json);
  });

  it("looks the policy up by the subject's audience and the target", async () => {
    await exchange();
    expect(policy).toHaveBeenCalledWith(SUBJECT_RESOURCE, TARGET);
  });

  it("a missing grant -> invalid_grant", async () => {
    m("grant", "findUnique").mockResolvedValue(null);
    await expectRefused(await exchange(), "invalid_grant", "Grant has been revoked");
  });

  it("a revoked grant -> invalid_grant, found by the subject's user, client and audience", async () => {
    m("grant", "findUnique").mockResolvedValue({ id: "g1", revokedAt: new Date() });
    await expectRefused(await exchange(), "invalid_grant", "Grant has been revoked");
    expect(m("grant", "findUnique")).toHaveBeenCalledWith({
      where: { userId_clientId_resource: { userId: "u1", clientId: ORIGINAL_CLIENT, resource: SUBJECT_RESOURCE } },
    });
  });

  it("a deactivated user -> invalid_grant", async () => {
    active.mockResolvedValue(false);
    await expectRefused(await exchange(), "invalid_grant", "User account is deactivated");
  });

  it("no delegation -> invalid_grant 'consent required'", async () => {
    m("grantDelegation", "findUnique").mockResolvedValue(null);
    await expectRefused(await exchange(), "invalid_grant", "consent required");
    expect(m("grantDelegation", "findUnique")).toHaveBeenCalledWith({ where: { grantId_targetResource: { grantId: "g1", targetResource: TARGET } } });
  });
});

describe("token exchange: scopes", () => {
  it("a requested scope outside the allowed set -> invalid_scope", async () => {
    // "ops" is consented but not in the policy; "admin" is in neither.
    await expectRefused(await exchange({ scope: "read ops" }), "invalid_scope");
    await expectRefused(await exchange({ scope: "admin" }), "invalid_scope");
  });

  it("nothing allowed -> invalid_scope", async () => {
    m("grantDelegation", "findUnique").mockResolvedValue({ scopes: ["ops"], releasedClaims: [] });
    await expectRefused(await exchange(), "invalid_scope");
  });

  it("scopes dropped by permittedScopes (group-gated) are not allowed", async () => {
    permitted.mockResolvedValue(["read"]);
    await expectRefused(await exchange({ scope: "read write" }), "invalid_scope");
  });

  it("without scope, issues the intersection of delegation and policy", async () => {
    const r = await exchange();
    expect(r.status).toBe(200);
    expect(permitted).toHaveBeenCalledWith(TARGET, "u1", ["read", "write"]);
    expect(mint).toHaveBeenCalledWith(expect.objectContaining({ scopes: ["read", "write"] }));
    expect(r.json["scope"]).toBe("read write");
  });

  it("a scope marked short-lived in the registry after consent is not issued", async () => {
    // Delegation and policy both still hold "write", but it is no longer delegable.
    writeScope().shortLived = true;
    const r = await exchange();
    expect(r.status).toBe(200);
    expect(permitted).toHaveBeenCalledWith(TARGET, "u1", ["read"]);
    expect(mint).toHaveBeenCalledWith(expect.objectContaining({ scopes: ["read"] }));
    mint.mockClear();
    await expectRefused(await exchange({ scope: "write" }), "invalid_scope");
  });

  it("with scope, issues the requested subset once each, ignoring the subject token's own scope", async () => {
    const r = await exchange({ scope: "write write" });
    expect(r.status).toBe(200);
    expect(mint).toHaveBeenCalledWith(expect.objectContaining({ scopes: ["write"] }));
    expect(r.json["scope"]).toBe("write");
  });
});

describe("token exchange: issuance", () => {
  it("answers the RFC 8693 shape and mints for the user as the original client with the actor", async () => {
    m("grantDelegation", "findUnique").mockResolvedValue({ scopes: ["read"], releasedClaims: [] });
    const r = await exchange();
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ access_token: "exchanged.jwt", issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer", expires_in: 300, scope: "read" });
    expect(r.json).not.toHaveProperty("refresh_token");
    expect(mint).toHaveBeenCalledWith({
      userId: "u1", clientId: ORIGINAL_CLIENT, resource: TARGET, scopes: ["read"], releaseClaims: [], actor: { sub: ACTOR_CLIENT }, maxTtlSeconds: 300,
    });
    expect(counter).toHaveBeenCalledWith("token_exchange_total", { outcome: "issued" });
  });

  it("caps the TTL at the subject token's remaining life when that is under 300 seconds", async () => {
    verify.mockResolvedValue(subjectClaims({ exp: nowSeconds() + 100 }) as never);
    await exchange();
    const { maxTtlSeconds } = mint.mock.calls[0]![0];
    expect(maxTtlSeconds).toBeGreaterThanOrEqual(99);
    expect(maxTtlSeconds).toBeLessThanOrEqual(100);
  });

  it("caps the TTL at 300 seconds when the subject token has longer left", async () => {
    verify.mockResolvedValue(subjectClaims({ exp: nowSeconds() + 900 }) as never);
    await exchange();
    expect(mint).toHaveBeenCalledWith(expect.objectContaining({ maxTtlSeconds: 300 }));
  });

  it("reports the scopes mintAccessToken actually put in the token", async () => {
    permitted.mockResolvedValue(["read", "gone"]);
    mint.mockResolvedValue({ accessToken: "exchanged.jwt", expiresIn: 300, scopes: ["read"] });
    expect((await exchange()).json["scope"]).toBe("read");
  });

  it("an empty minted scope is refused and the token is not returned", async () => {
    mint.mockResolvedValue({ accessToken: "exchanged.jwt", expiresIn: 300, scopes: [] });
    const r = await exchange();
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_scope");
    expect(r.json["error_description"]).toBe("No scope is available for this exchange");
    expect(r.json).not.toHaveProperty("access_token");
    expect(counter).toHaveBeenCalledWith("token_exchange_total", { outcome: "invalid_scope" });
  });

  it("releases only claims the target registers and the user consented to", async () => {
    targetServer().releaseClaims = ["email", "name"];
    m("grantDelegation", "findUnique").mockResolvedValue({ scopes: ["read"], releasedClaims: ["email", "phone"] });
    expect((await exchange()).status).toBe(200);
    expect(mint).toHaveBeenCalledWith(expect.objectContaining({ releaseClaims: ["email"] }));
  });

  it("a target that left the registry between checks -> invalid_target", async () => {
    mint.mockRejectedValue(new UnregisteredResourceError(TARGET));
    const r = await exchange();
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_target");
    expect(counter).toHaveBeenCalledWith("token_exchange_total", { outcome: "invalid_target" });
  });
});

import { createHash } from "node:crypto";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { CLIENT_ID, RESOURCE, clientRow, createPrismaMock, getPath, postEmpty, postForm, startRouterApp, type RouterApp } from "../test-helpers/oauth-harness.js";
import { cookieClient, csrfFrom } from "../test-helpers/http.js";
import { cookieName } from "../cookies.js";
import { config } from "../config.js";

vi.mock("../db.js", async () => ({ prisma: (await import("../test-helpers/oauth-harness.js")).createPrismaMock() }));
vi.mock("../resource-registry.js", async () => (await import("../test-helpers/oauth-harness.js")).fakeResourceRegistry());
vi.mock("../clients/cimd.js", () => ({ resolveClient: vi.fn() }));
vi.mock("./client-assertion.js", () => ({ authenticateClient: vi.fn() }));
vi.mock("../identity/oidc.js", () => ({ startUpstreamAuth: vi.fn() }));
vi.mock("../identity/session.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../identity/session.js")>()), getSessionUserId: vi.fn() }));

import { prisma } from "../db.js";
import { resolveClient } from "../clients/cimd.js";
import { getSessionUserId } from "../identity/session.js";
import { authenticateClient } from "./client-assertion.js";
import { OAuthError } from "./oauth-error.js";
import { grantsRouter } from "./grants.js";
import { resetRateLimiters } from "../rate-limit.js";

const db = prisma as unknown as ReturnType<typeof createPrismaMock>;
const resolve = vi.mocked(resolveClient);
const session = vi.mocked(getSessionUserId);
const authenticate = vi.mocked(authenticateClient);
const m = (model: string, method: string) => db[model]![method]!;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

const ISSUERS: Array<[string, string]> = [["https://auth.example.test", "https"], ["http://localhost:3000", "http"]];
/** The cookie-clearing Set-Cookie line for `base`, asserted to be at Path=/ and Secure exactly when https. */
function expectCleared(res: { headers: Headers }, base: string) {
  const wire = cookieName(base);
  const line = res.headers.getSetCookie().find((l) => l.startsWith(`${wire}=;`));
  expect(line, `clear of ${wire}`).toBeDefined();
  expect(line).toMatch(/; Path=\/(;|$)/);
  expect(line).toMatch(/; Expires=/);
  if (config.issuerUrl.startsWith("https:")) {
    expect(wire).toBe(`__Host-${base}`);
    expect(line).toMatch(/; Secure/);
  } else {
    expect(wire).toBe(base);
    expect(line).not.toMatch(/; Secure/);
  }
}
const savedIssuer = config.issuerUrl;
afterEach(() => {
  config.issuerUrl = savedIssuer;
});

let app: RouterApp;
beforeAll(async () => {
  app = await startRouterApp(grantsRouter);
});
afterAll(() => app.close());

beforeEach(() => {
  resetRateLimiters();
  db.reset();
  resolve.mockReset().mockResolvedValue(clientRow() as never);
  // Stands in for the real authenticateClient: resolve through the mocked
  // resolveClient, and refuse an unresolvable client the way the real one does.
  authenticate.mockReset().mockImplementation(async (clientId) => {
    const client = await resolve(clientId);
    if (!client) throw new OAuthError("invalid_client", "Client could not be resolved");
    return client;
  });
  session.mockReset().mockResolvedValue("u1");
  m("refreshToken", "updateMany").mockResolvedValue({ count: 2 });
  m("authorizationRequest", "create").mockResolvedValue({});
});

const revoke = (fields: Record<string, string | string[]>) => postForm(app.baseUrl, "/oauth/revoke", fields);
const rtEntry = (over: Record<string, unknown> = {}) => ({ tokenHash: sha("rt"), clientId: CLIENT_ID, grantId: "g1", ...over });

describe("POST /oauth/revoke (RFC 7009)", () => {
  it("revokes every live token on the grant when the token belongs to the requesting client (P0)", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(rtEntry());
    const r = await revoke({ token: "rt", client_id: CLIENT_ID });
    expect(r.status).toBe(200);
    expect(m("refreshToken", "findUnique").mock.calls[0]![0]).toEqual({ where: { tokenHash: sha("rt") } });
    const call = m("refreshToken", "updateMany").mock.calls[0]![0];
    expect(call.where).toEqual({ grantId: "g1", revokedAt: null });
    expect(call.data.revokedAt).toBeInstanceOf(Date);
  });

  it("answers 200 but revokes nothing for another client's token (P0)", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(rtEntry({ clientId: "https://other.example.test/c.json" }));
    const r = await revoke({ token: "rt", client_id: CLIENT_ID });
    expect(r.status).toBe(200);
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });

  it.each([
    ["an unknown token (or an access token)", () => m("refreshToken", "findUnique").mockResolvedValue(null)],
    ["an already-revoked token", () => m("refreshToken", "findUnique").mockResolvedValue(rtEntry())],
  ])("answers 200 for %s (P0)", async (_n, arrange) => {
    arrange();
    m("refreshToken", "updateMany").mockResolvedValue({ count: 0 });
    const r = await revoke({ token: "whatever", client_id: CLIENT_ID });
    expect(r.status).toBe(200);
    expect(r.text).toBe("");
  });

  it("answers 200 for a client that can no longer be resolved, with no authentication attempted", async () => {
    resolve.mockResolvedValue(null);
    m("refreshToken", "findUnique").mockResolvedValue(null);
    expect((await revoke({ token: "rt", client_id: CLIENT_ID })).status).toBe(200);
    expect(authenticate).not.toHaveBeenCalled();
  });

  it("refuses with invalid_client and revokes nothing when the token is the client's own but the client can't be resolved (P0)", async () => {
    resolve.mockResolvedValue(null);
    m("refreshToken", "findUnique").mockResolvedValue(rtEntry());
    const r = await revoke({ token: "rt", client_id: CLIENT_ID });
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_client");
    expect(r.json["error_description"]).toBe("Client could not be resolved");
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });

  it("a failing client assertion is rejected and revokes nothing (P0)", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(rtEntry());
    authenticate.mockRejectedValue(new OAuthError("invalid_client", "bad"));
    const r = await revoke({ token: "rt", client_id: CLIENT_ID });
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_client");
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });

  // The client is authenticated only for a token that exists and is its own, so
  // an unauthenticated caller can't make this endpoint verify assertions (JWKS
  // fetch, signature check, jti store) just by sending arbitrary tokens.
  it("never authenticates the client for a token that does not exist, and still answers 200", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(null);
    const r = await revoke({ token: "nope", client_id: CLIENT_ID, client_assertion: "x".repeat(60_000) });
    expect(r.status).toBe(200);
    expect(r.text).toBe("");
    expect(authenticate).not.toHaveBeenCalled();
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });

  it("never authenticates the client for another client's token, and still answers 200", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(rtEntry({ clientId: "https://other.example.test/c.json" }));
    expect((await revoke({ token: "rt", client_id: CLIENT_ID })).status).toBe(200);
    expect(authenticate).not.toHaveBeenCalled();
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });

  it("authenticates the client once the token is found to be its own", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(rtEntry());
    expect((await revoke({ token: "rt", client_id: CLIENT_ID })).status).toBe(200);
    expect(authenticate).toHaveBeenCalledTimes(1);
  });

  it("answers 429 temporarily_unavailable after 60 requests a minute from one address", async () => {
    m("refreshToken", "findUnique").mockResolvedValue(null);
    for (let i = 0; i < 60; i++) expect((await revoke({ token: "t", client_id: CLIENT_ID })).status).toBe(200);
    const r = await revoke({ token: "t", client_id: CLIENT_ID });
    expect(r.status).toBe(429);
    expect(r.json["error"]).toBe("temporarily_unavailable");
    expect(m("refreshToken", "findUnique")).toHaveBeenCalledTimes(60);
  });

  it("missing token or client_id -> invalid_request", async () => {
    expect((await revoke({ client_id: CLIENT_ID })).json["error"]).toBe("invalid_request");
    expect((await revoke({ token: "rt" })).json["error"]).toBe("invalid_request");
  });

  it("no body at all -> invalid_request, not a crash (bug 1)", async () => {
    const r = await postEmpty(app.baseUrl, "/oauth/revoke");
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_request");
  });

  it.each([
    ["token", { token: ["a", "b"], client_id: CLIENT_ID }],
    ["client_id", { token: "rt", client_id: [CLIENT_ID, CLIENT_ID] }],
  ])("a repeated %s -> invalid_request (bug 2)", async (_n, fields) => {
    const r = await revoke(fields);
    expect(r.status).toBe(400);
    expect(r.json["error"]).toBe("invalid_request");
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });
});

describe("POST /grants/:id/revoke", () => {
  // csrfFrom needs a form on the page, so the listing needs at least one grant.
  beforeEach(() => {
    m("grant", "findMany").mockResolvedValue([{ id: "g1", clientId: CLIENT_ID, resource: RESOURCE, scopes: ["read"], grantedAt: new Date(), delegations: [] }]);
  });
  async function post(id: string, csrf: "valid" | "wrong" | "none" = "valid") {
    const client = cookieClient();
    const page = await getPath(app.baseUrl, "/grants", client.fetch);
    const token = csrf === "valid" ? csrfFrom(page.text) : "0".repeat(64);
    return postForm(app.baseUrl, `/grants/${id}/revoke`, csrf === "none" ? {} : { csrf_token: token }, client.fetch);
  }

  it("requires a session (P0)", async () => {
    session.mockResolvedValue(null);
    const r = await postForm(app.baseUrl, "/grants/g1/revoke", { csrf_token: "x" });
    expect(r.status).toBe(401);
    expect(m("grant", "update")).not.toHaveBeenCalled();
  });

  it.each([["wrong"], ["none"]] as const)("requires a valid CSRF token (%s) (P0)", async (kind) => {
    m("grant", "findUnique").mockResolvedValue({ id: "g1", userId: "u1", clientId: CLIENT_ID, resource: RESOURCE });
    const r = await post("g1", kind);
    expect(r.status).toBe(403);
    expect(m("grant", "update")).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
  });

  it("P0 a token issued to one user is refused for another (M4)", async () => {
    m("grant", "findUnique").mockResolvedValue({ id: "g1", userId: "u2", clientId: CLIENT_ID, resource: RESOURCE });
    const client = cookieClient();
    const token = csrfFrom((await getPath(app.baseUrl, "/grants", client.fetch)).text);
    session.mockResolvedValue("u2");
    const r = await postForm(app.baseUrl, "/grants/g1/revoke", { csrf_token: token }, client.fetch);
    expect(r.status).toBe(403);
    expect(m("grant", "update")).not.toHaveBeenCalled();
  });

  it("P0 the logout token does not work for the revoke form, nor the reverse (M4)", async () => {
    m("grant", "findMany").mockResolvedValue([{ id: "g1", clientId: CLIENT_ID, resource: RESOURCE, scopes: [], grantedAt: new Date(), delegations: [] }]);
    m("grant", "findUnique").mockResolvedValue({ id: "g1", userId: "u1", clientId: CLIENT_ID, resource: RESOURCE });
    const client = cookieClient();
    const html = (await getPath(app.baseUrl, "/grants", client.fetch)).text;
    const logoutToken = csrfFrom(html.split("<form").find((f) => f.includes('action="/auth/logout"'))!);
    const revokeToken = csrfFrom(html);
    const grantsCookie = cookieName("csrf_grants");
    const logoutCookie = cookieName("csrf_logout");
    expect(client.cookies.get(grantsCookie)).toBeDefined();
    expect(client.cookies.get(logoutCookie)).toBeDefined();
    expect(client.cookies.get(grantsCookie)).not.toBe(client.cookies.get(logoutCookie));

    // The two forms have different cookies, so swapping tokens alone fails anyway. Make the
    // cookie match as well (the planted-cookie case): only the purpose can then refuse it.
    const asLogout = cookieClient();
    asLogout.cookies.set(grantsCookie, client.cookies.get(logoutCookie)!);
    expect((await postForm(app.baseUrl, "/grants/g1/revoke", { csrf_token: logoutToken }, asLogout.fetch)).status).toBe(403);

    const asRevoke = cookieClient();
    asRevoke.cookies.set(logoutCookie, client.cookies.get(grantsCookie)!);
    expect((await postForm(app.baseUrl, "/auth/logout", { csrf_token: revokeToken }, asRevoke.fetch)).status).toBe(403);

    expect(m("grant", "update")).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
    expect(m("user", "update")).not.toHaveBeenCalled();
  });

  it("P0 a logout token minted for one user is refused for another and revokes nothing (M4)", async () => {
    m("grant", "findMany").mockResolvedValue([]);
    const client = cookieClient();
    const html = (await getPath(app.baseUrl, "/grants", client.fetch)).text;
    const token = csrfFrom(html.split("<form").find((f) => f.includes('action="/auth/logout"'))!);
    session.mockResolvedValue("u2");
    const r = await postForm(app.baseUrl, "/auth/logout", { csrf_token: token }, client.fetch);
    expect(r.status).toBe(403);
    expect(r.headers.getSetCookie().join(";")).not.toMatch(/session=;/);
    expect(m("user", "update")).not.toHaveBeenCalled();
    // and it still works for the user it was minted for
    session.mockResolvedValue("u1");
    m("user", "update").mockResolvedValue({ sessionEpoch: 1 });
    expect((await postForm(app.baseUrl, "/auth/logout", { csrf_token: token }, client.fetch)).status).toBe(200);
  });

  it.each([
    ["an unknown grant", null],
    ["another user's grant", { id: "g1", userId: "someone-else", clientId: CLIENT_ID, resource: RESOURCE }],
  ])("%s is a 404 and revokes nothing (P0)", async (_n, row) => {
    m("grant", "findUnique").mockResolvedValue(row);
    const r = await post("g1");
    expect(r.status).toBe(404);
    expect(m("grant", "updateMany")).not.toHaveBeenCalled();
    expect(m("refreshToken", "updateMany")).not.toHaveBeenCalled();
  });

  it("the owner revokes the grant and its refresh tokens in one transaction, then returns to /grants (P0)", async () => {
    m("grant", "findUnique").mockResolvedValue({ id: "g1", userId: "u1", clientId: CLIENT_ID, resource: RESOURCE });
    m("grant", "updateMany").mockResolvedValue({ count: 1 });
    m("refreshToken", "updateMany").mockResolvedValue({ count: 1 });
    const r = await post("g1");
    expect(m("grant", "findMany").mock.calls.at(-1)![0].where).toEqual({ id: "g1", revokedAt: null });
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/grants");
    expect(m("grant", "updateMany").mock.calls[0]![0].where).toEqual({ id: { in: ["g1"] }, revokedAt: null });
    expect(m("grant", "updateMany").mock.calls[0]![0].data.revokedAt).toBeInstanceOf(Date);
    expect(m("refreshToken", "updateMany").mock.calls[0]![0].where).toEqual({ grantId: { in: ["g1"] }, revokedAt: null });
    expect(db.$transaction).toHaveBeenCalledTimes(1);
  });
});

describe("POST /grants/:id/delegations/:delegationId/revoke", () => {
  const delegation = (over: Record<string, unknown> = {}) => ({ id: "d1", grantId: "g1", targetResource: "https://target.example.test", grant: { id: "g1", userId: "u1" }, ...over });
  // csrfFrom needs a form on the page, so the listing needs at least one grant.
  beforeEach(() => {
    m("grant", "findMany").mockResolvedValue([{ id: "g1", clientId: CLIENT_ID, resource: RESOURCE, scopes: ["read"], grantedAt: new Date(), delegations: [] }]);
    m("grantDelegation", "findUnique").mockResolvedValue(delegation());
    m("grantDelegation", "deleteMany").mockResolvedValue({ count: 1 });
  });
  async function post(csrf: "valid" | "wrong" | "none" = "valid", path = "/grants/g1/delegations/d1/revoke") {
    const client = cookieClient();
    const page = await getPath(app.baseUrl, "/grants", client.fetch);
    const token = csrf === "valid" ? csrfFrom(page.text) : "0".repeat(64);
    return postForm(app.baseUrl, path, csrf === "none" ? {} : { csrf_token: token }, client.fetch);
  }

  it("the owner deletes the delegation, keeps the grant, and returns to /grants", async () => {
    const r = await post();
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/grants");
    expect(m("grantDelegation", "deleteMany")).toHaveBeenCalledWith({ where: { id: "d1", grantId: "g1" } });
    expect(m("grant", "updateMany")).not.toHaveBeenCalled();
  });

  it("a double-submit (delete count 0) is treated as already done, not a 500", async () => {
    m("grantDelegation", "deleteMany").mockResolvedValue({ count: 0 });
    const r = await post();
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/grants");
  });

  it("requires a session", async () => {
    session.mockResolvedValue(null);
    const r = await postForm(app.baseUrl, "/grants/g1/delegations/d1/revoke", { csrf_token: "x" });
    expect(r.status).toBe(401);
    expect(m("grantDelegation", "deleteMany")).not.toHaveBeenCalled();
  });

  it.each([["wrong"], ["none"]] as const)("a bad CSRF token (%s) is refused and deletes nothing", async (kind) => {
    const r = await post(kind);
    expect(r.status).toBe(403);
    expect(m("grantDelegation", "deleteMany")).not.toHaveBeenCalled();
  });

  it.each([
    ["an unknown delegation", null],
    ["another user's delegation", delegation({ grant: { id: "g1", userId: "someone-else" } })],
    ["a delegation on a different grant than the URL names", delegation({ grantId: "g2", grant: { id: "g2", userId: "u1" } })],
  ])("%s is a 404 and deletes nothing", async (_n, row) => {
    m("grantDelegation", "findUnique").mockResolvedValue(row);
    const r = await post();
    expect(r.status).toBe(404);
    expect(m("grantDelegation", "deleteMany")).not.toHaveBeenCalled();
  });
});

describe("GET /grants and /auth/logout", () => {
  it("without a session starts a self-login flow instead of listing anything (P0)", async () => {
    session.mockResolvedValue(null);
    const r = await getPath(app.baseUrl, "/grants");
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toMatch(/^\/auth\/login\?flow=[0-9a-f]+$/);
    expect(m("grant", "findMany")).not.toHaveBeenCalled();
  });

  it("lists only the signed-in user's live grants (P1)", async () => {
    m("grant", "findMany").mockResolvedValue([{ id: "g1", clientId: CLIENT_ID, resource: RESOURCE, scopes: ["read", "write"], grantedAt: new Date("2026-01-02T03:04:05Z"), delegations: [] }]);
    const r = await getPath(app.baseUrl, "/grants");
    expect(m("grant", "findMany").mock.calls[0]![0].where).toEqual({ userId: "u1", revokedAt: null });
    expect(r.text).toContain("Test client");
    expect(r.text).toContain("client.example.test");
    expect(r.text).toContain("Test MCP");
    expect(r.text).toContain("<code>read</code>, <code>write</code>");
    expect(r.text).toContain('action="/grants/g1/revoke"');
    expect(r.headers.getSetCookie().join(";")).toContain("csrf_grants=");
  });

  it("lists each grant's delegations with the target's name, scopes and shared claims, and a revoke form", async () => {
    m("grant", "findMany").mockResolvedValue([
      {
        id: "g1", clientId: CLIENT_ID, resource: RESOURCE, scopes: ["read"], grantedAt: new Date(),
        delegations: [
          { id: "d1", targetResource: RESOURCE, scopes: ["read", "write"], releasedClaims: ["email"] },
          { id: "d2", targetResource: "https://gone.example.test", scopes: ["<b>x</b>"], releasedClaims: [] },
        ],
      },
    ]);
    const r = await getPath(app.baseUrl, "/grants");
    expect(m("grant", "findMany").mock.calls[0]![0].include).toEqual({ delegations: { orderBy: { targetResource: "asc" } } });
    expect(r.text).toContain("can reach <strong>Test MCP</strong>: <code>read</code>, <code>write</code>, sharing email");
    expect(r.text).toContain("<strong>https://gone.example.test</strong>");
    expect(r.text).toContain("&lt;b&gt;x&lt;/b&gt;");
    expect(r.text).toContain('action="/grants/g1/delegations/d1/revoke"');
    expect(r.text).toContain('action="/grants/g1/delegations/d2/revoke"');
  });

  it("links to /admin for an admin and only for an admin", async () => {
    m("grant", "findMany").mockResolvedValue([]);
    m("localUser", "findUnique").mockResolvedValue({ isAdmin: true, isActive: true, user: { deactivatedAt: null } });
    expect((await getPath(app.baseUrl, "/grants")).text).toContain('href="/admin"');
    m("localUser", "findUnique").mockResolvedValue({ isAdmin: false, isActive: true, user: { deactivatedAt: null } });
    expect((await getPath(app.baseUrl, "/grants")).text).not.toContain('href="/admin"');
  });

  it("escapes hostile client names and scopes (P1)", async () => {
    resolve.mockResolvedValue(clientRow({ metadata: { client_name: "<img src=x onerror=alert(1)>" } }) as never);
    m("grant", "findMany").mockResolvedValue([{ id: "g1", clientId: CLIENT_ID, resource: RESOURCE, scopes: ["<b>x</b>"], grantedAt: new Date(), delegations: [] }]);
    const r = await getPath(app.baseUrl, "/grants");
    expect(r.text).not.toContain("<img src=x");
    expect(r.text).not.toContain("<b>x</b>");
    expect(r.text).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });

  it("shows an empty state, and falls back to the client id when the client no longer resolves (P1)", async () => {
    m("grant", "findMany").mockResolvedValue([]);
    expect((await getPath(app.baseUrl, "/grants")).text).toContain("No active grants");
    resolve.mockResolvedValue(null);
    m("grant", "findMany").mockResolvedValue([{ id: "g1", clientId: CLIENT_ID, resource: "https://gone.example.test", scopes: [], grantedAt: new Date(), delegations: [] }]);
    const r = await getPath(app.baseUrl, "/grants");
    expect(r.text).toContain(CLIENT_ID);
    expect(r.text).toContain("https://gone.example.test");
  });

  /** A browser that has loaded /grants, so it holds the signed logout CSRF cookie. */
  async function logoutToken() {
    m("grant", "findMany").mockResolvedValue([]);
    const jar = cookieClient();
    const page = await jar.fetch(`${app.baseUrl}/grants`);
    const html = await page.text();
    const form = html.split("<form").find((f) => f.includes('action="/auth/logout"'))!;
    return { jar, csrf: csrfFrom(form) };
  }

  it("POST /auth/logout without the CSRF token is refused: nothing is revoked or cleared (M6)", async () => {
    const { jar } = await logoutToken();
    for (const fields of [{} as Record<string, string>, { csrf_token: "0".repeat(64) }]) {
      const r = await postForm(app.baseUrl, "/auth/logout", fields, jar.fetch);
      expect(r.status).toBe(403);
      expect(r.headers.getSetCookie().join(";")).not.toMatch(/session=;/);
    }
    expect((await postEmpty(app.baseUrl, "/auth/logout")).status).toBe(403);
    expect(m("user", "update")).not.toHaveBeenCalled();
  });

  it("POST /auth/logout with the CSRF token bumps the session epoch and clears the cookie (M5, M6)", async () => {
    m("user", "update").mockResolvedValue({ sessionEpoch: 1 });
    const { jar, csrf } = await logoutToken();
    const r = await postForm(app.baseUrl, "/auth/logout", { csrf_token: csrf }, jar.fetch);
    expect(r.status).toBe(200);
    expect(r.headers.getSetCookie().join(";")).toMatch(/session=;/);
    expect(m("user", "update").mock.calls[0]![0]).toMatchObject({ where: { id: "u1" }, data: { sessionEpoch: { increment: 1 } } });
  });

  it.each(ISSUERS)("POST /auth/logout clears the session and logout CSRF cookies under their wire names at Path=/ (%s)", async (issuer) => {
    config.issuerUrl = issuer;
    m("user", "update").mockResolvedValue({ sessionEpoch: 1 });
    const { jar, csrf } = await logoutToken();
    const r = await postForm(app.baseUrl, "/auth/logout", { csrf_token: csrf }, jar.fetch);
    expect(r.status).toBe(200);
    expectCleared(r, "csrf_logout");
    expectCleared(r, "session");
    expectCleared(r, "reauth");
  });

  it("POST /auth/logout from a browser that never loaded a page with the button is refused and revokes nothing", async () => {
    session.mockResolvedValue(null);
    const jar = cookieClient();
    await jar.fetch(`${app.baseUrl}/grants`, { redirect: "manual" }); // logged out: redirected, no logout token issued
    const r = await postEmpty(app.baseUrl, "/auth/logout");
    expect(r.status).toBe(403);
    expect(m("user", "update")).not.toHaveBeenCalled();
  });

});

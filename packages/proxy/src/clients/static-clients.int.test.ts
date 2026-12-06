import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "../db.js";
import { cookieClient, form } from "../test-helpers/http.js";
import { disconnectDb, truncateAll } from "../test-helpers/db.js";
import { E2E_RESOURCE, locationOf, loginForFlow, setupFirstAccount, submitConsent } from "../test-helpers/e2e-flow.js";
import { pkce, seedClient, seedGrant, seedRefreshToken, seedResourceServer, seedUser } from "../test-helpers/seed.js";
import { pruneExpiredRows } from "../cleanup.js";
import { resolveClient } from "./cimd.js";
import {
  createStaticClient,
  findStaticClient,
  listStaticClients,
  previewStaticClientRemoval,
  removeStaticClient,
  StaticClientError,
  updateStaticClient,
} from "./static-clients.js";

beforeEach(truncateAll);
afterAll(disconnectDb);

const input = { clientName: "Proton Lumo", redirectUris: ["http://127.0.0.1:9876/callback"] };
const auditRows = () => prisma.adminAuditLog.findMany({ orderBy: { at: "asc" } });

describe("static clients", () => {
  it("create stores a static, non-expiring row with CimdDocument-shaped metadata and an audit row", async () => {
    const client = await createStaticClient({ ...input, redirectUris: [...input.redirectUris, input.redirectUris[0]!] }, "user:u1");
    expect(client.clientId).toMatch(/^static_[A-Za-z0-9_-]{32}$/);
    expect(client).toMatchObject({ clientName: "Proton Lumo", redirectUris: input.redirectUris, liveGrants: 0 });

    const row = await prisma.oauthClient.findUniqueOrThrow({ where: { clientId: client.clientId } });
    expect(row).toMatchObject({ source: "static", expiresAt: null, trustLevel: "allowlisted" });
    expect(row.metadata).toEqual({
      client_id: client.clientId,
      client_name: "Proton Lumo",
      redirect_uris: input.redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    });
    expect(await auditRows()).toMatchObject([
      { actor: "user:u1", action: "static-client.create", target: client.clientId, after: { clientName: "Proton Lumo", redirectUris: input.redirectUris } },
    ]);
  });

  it("an invalid input stores and logs nothing", async () => {
    await expect(createStaticClient({ ...input, redirectUris: ["http://example.com/cb"] }, "user:u1")).rejects.toThrow(StaticClientError);
    expect(await prisma.oauthClient.count()).toBe(0);
    expect(await prisma.adminAuditLog.count()).toBe(0);
  });

  it("list returns static clients newest first with live grant counts, and ignores cimd rows", async () => {
    const user = await seedUser();
    const a = await createStaticClient({ ...input, clientName: "A" }, "cli");
    const b = await createStaticClient({ ...input, clientName: "B" }, "cli");
    await seedClient();
    await seedGrant({ userId: user.id, clientId: a.clientId });
    await seedGrant({ userId: user.id, clientId: a.clientId, resource: "https://other.example.test", revokedAt: new Date() });
    const list = await listStaticClients();
    expect(list.map((c) => [c.clientName, c.liveGrants])).toEqual([["B", 0], ["A", 1]]);
    expect(list[0]?.clientId).toBe(b.clientId);
  });

  it("find returns null for a missing id and for a non-static row", async () => {
    const cimd = await seedClient();
    expect(await findStaticClient("static_missing")).toBeNull();
    expect(await findStaticClient(cimd.clientId)).toBeNull();
  });

  it("update replaces name and redirect URIs, keeps grants and tokens, and audits before/after", async () => {
    const user = await seedUser();
    const client = await createStaticClient(input, "user:u1");
    const grant = await seedGrant({ userId: user.id, clientId: client.clientId });
    const { row } = await seedRefreshToken({ userId: user.id, clientId: client.clientId, grantId: grant.id });

    await updateStaticClient(client.clientId, { clientName: "Lumo 2", redirectUris: ["https://lumo.example.test/cb"] }, "user:u2");
    expect(await findStaticClient(client.clientId)).toMatchObject({ clientId: client.clientId, clientName: "Lumo 2", redirectUris: ["https://lumo.example.test/cb"], liveGrants: 1 });
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: grant.id } })).revokedAt).toBeNull();
    expect((await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: row.tokenHash } })).revokedAt).toBeNull();
    expect((await auditRows())[1]).toMatchObject({
      actor: "user:u2",
      action: "static-client.update",
      target: client.clientId,
      before: { clientName: "Proton Lumo", redirectUris: input.redirectUris },
      after: { clientName: "Lumo 2", redirectUris: ["https://lumo.example.test/cb"] },
    });
  });

  it("update, remove and preview refuse a missing id and never touch a cimd row", async () => {
    const cimd = await seedClient();
    for (const id of ["static_missing", cimd.clientId]) {
      await expect(updateStaticClient(id, input, "cli")).rejects.toThrow(/No registered client/);
      await expect(removeStaticClient(id, "cli")).rejects.toThrow(/No registered client/);
      await expect(previewStaticClientRemoval(id)).rejects.toThrow(StaticClientError);
    }
    expect(await prisma.oauthClient.findUnique({ where: { clientId: cimd.clientId } })).not.toBeNull();
    expect(await prisma.adminAuditLog.count()).toBe(0);
  });

  it("remove revokes live grants and refresh tokens, deletes the row, and audits", async () => {
    const user = await seedUser();
    const client = await createStaticClient(input, "cli");
    const other = await createStaticClient({ ...input, clientName: "Other" }, "cli");
    const grant = await seedGrant({ userId: user.id, clientId: client.clientId });
    const { row } = await seedRefreshToken({ userId: user.id, clientId: client.clientId, grantId: grant.id });
    const otherGrant = await seedGrant({ userId: user.id, clientId: other.clientId });

    expect(await previewStaticClientRemoval(client.clientId)).toMatchObject({ grantsToRevoke: 1, tokensToRevoke: 1, client: { clientId: client.clientId } });
    expect(await removeStaticClient(client.clientId, "user:u1")).toEqual({ clientName: "Proton Lumo", grantsRevoked: 1, tokensRevoked: 1 });

    expect(await prisma.oauthClient.findUnique({ where: { clientId: client.clientId } })).toBeNull();
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: grant.id } })).revokedAt).not.toBeNull();
    expect((await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: row.tokenHash } })).revokedAt).not.toBeNull();
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: otherGrant.id } })).revokedAt).toBeNull();
    expect((await auditRows()).at(-1)).toMatchObject({
      actor: "user:u1",
      action: "static-client.remove",
      target: client.clientId,
      before: { clientName: "Proton Lumo" },
      after: { grantsRevoked: 1, tokensRevoked: 1 },
    });
  });

  it("resolveClient serves a created client as allowlisted and returns null after removal", async () => {
    const client = await createStaticClient(input, "cli");
    expect(await resolveClient(client.clientId)).toMatchObject({ clientId: client.clientId, source: "static", trustLevel: "allowlisted" });
    await removeStaticClient(client.clientId, "cli");
    expect(await resolveClient(client.clientId)).toBeNull();
  });
});

describe("static client redirect URIs", () => {
  const storedUris = async (clientId: string) => (await findStaticClient(clientId))!.redirectUris;
  const distinct = (n: number) => Array.from({ length: n }, (_, i) => `https://a.example/cb${i}`);

  it("accepts 10 distinct URIs plus a duplicate, storing 10", async () => {
    const c = await createStaticClient({ ...input, redirectUris: [...distinct(10), "https://a.example/cb0"] }, "cli");
    expect(await storedUris(c.clientId)).toHaveLength(10);
  });

  it("refuses 11 distinct URIs", async () => {
    await expect(createStaticClient({ ...input, redirectUris: distinct(11) }, "cli")).rejects.toThrow(/limit is 10/);
  });

  it.each([
    ["https://App.Example/cb", "https://app.example/cb"],
    ["https://app.example:443/cb", "https://app.example/cb"],
    ["https://app.example", "https://app.example/"],
  ])("refuses the non-canonical %s and names the canonical form", async (typed, canonical) => {
    await expect(createStaticClient({ ...input, redirectUris: [typed] }, "cli")).rejects.toThrow(`enter it as "${canonical}"`);
    expect(await prisma.oauthClient.count()).toBe(0);
  });

  it("stores canonical URIs exactly as entered", async () => {
    const c = await createStaticClient({ ...input, redirectUris: ["https://app.example/cb", "http://127.0.0.1:9876/callback"] }, "cli");
    expect(await storedUris(c.clientId)).toEqual(["https://app.example/cb", "http://127.0.0.1:9876/callback"]);
  });

  it.each(["com.example.app:/cb", "https://u@h.example/cb", "https://h.example/a/../cb", "urn:mcp-auth:x"])("refuses %s and stores nothing", async (uri) => {
    await expect(createStaticClient({ ...input, redirectUris: [uri] }, "cli")).rejects.toThrow(StaticClientError);
    await expect(updateStaticClient("static_x", { ...input, redirectUris: [uri] }, "cli")).rejects.toThrow(StaticClientError);
    expect(await prisma.oauthClient.count()).toBe(0);
  });
});

describe("static client rows and other tables", () => {
  it("resolveClient re-asserts allowlisted trust on a static row stored as unverified", async () => {
    const row = await seedClient({ clientId: "static_seeded", source: "static", expiresAt: null, trustLevel: "unverified" });
    expect(await resolveClient(row.clientId)).toMatchObject({ trustLevel: "allowlisted" });
    expect((await prisma.oauthClient.findUniqueOrThrow({ where: { clientId: row.clientId } })).trustLevel).toBe("allowlisted");
  });

  it("the cleanup job leaves a static row alone", async () => {
    const c = await createStaticClient(input, "cli");
    await seedClient({ expiresAt: new Date(Date.now() - 1000) });
    await pruneExpiredRows();
    expect(await findStaticClient(c.clientId)).not.toBeNull();
  });

  it("removing a static client leaves a cimd client, its grant and refresh token untouched, and writes one remove audit row", async () => {
    const user = await seedUser();
    const cimd = await seedClient();
    const cimdGrant = await seedGrant({ userId: user.id, clientId: cimd.clientId });
    const { row: cimdToken } = await seedRefreshToken({ userId: user.id, clientId: cimd.clientId, grantId: cimdGrant.id });
    const c = await createStaticClient(input, "cli");
    await seedGrant({ userId: user.id, clientId: c.clientId });
    await prisma.adminAuditLog.deleteMany();

    await removeStaticClient(c.clientId, "cli");

    expect(await prisma.oauthClient.findUnique({ where: { clientId: cimd.clientId } })).not.toBeNull();
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: cimdGrant.id } })).revokedAt).toBeNull();
    expect((await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: cimdToken.tokenHash } })).revokedAt).toBeNull();
    const audit = await auditRows();
    expect(audit.map((a) => a.action)).toEqual(["static-client.remove"]);
  });

  it("two concurrent removes: one succeeds, the other is a StaticClientError", async () => {
    const c = await createStaticClient(input, "cli");
    await prisma.adminAuditLog.deleteMany();
    const results = await Promise.allSettled([removeStaticClient(c.clientId, "a"), removeStaticClient(c.clientId, "b")]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(rejected).toHaveLength(1);
    expect(rejected[0]!.reason).toBeInstanceOf(StaticClientError);
    expect(await prisma.adminAuditLog.count()).toBe(1);
  });

  it("an update racing a remove never surfaces a Prisma error", async () => {
    for (let i = 0; i < 10; i++) {
      const c = await createStaticClient(input, "cli");
      const results = await Promise.allSettled([updateStaticClient(c.clientId, { ...input, clientName: `N${i}` }, "a"), removeStaticClient(c.clientId, "b")]);
      for (const r of results) {
        if (r.status === "rejected") expect(r.reason).toBeInstanceOf(StaticClientError);
      }
      expect(results[1]!.status).toBe("fulfilled");
    }
  });
});

describe("static client, end to end", () => {
  let app: { baseUrl: string; close: () => Promise<void> };
  beforeAll(async () => {
    const { startApp } = await import("../test-helpers/app.js");
    app = await startApp();
  });
  afterAll(async () => {
    await app?.close();
  });

  it("completes authorize, consent, token and refresh with a different loopback port", async () => {
    await seedResourceServer({ identifier: E2E_RESOURCE, displayName: "E2E MCP", scopes: [{ name: "files:read", description: "Read files" }] });
    const { ensureActiveSigningKey } = await import("../crypto/signing-keys.js");
    await ensureActiveSigningKey();
    const client = await createStaticClient({ clientName: "Lumo Desktop", redirectUris: ["http://127.0.0.1:9876/callback"] }, "cli");
    const redirectUri = "http://127.0.0.1:9877/callback";

    const browser = cookieClient();
    await setupFirstAccount(browser, app.baseUrl);
    browser.cookies.clear();

    const { verifier, challenge } = pkce();
    const authorize = new URL(`${app.baseUrl}/oauth/authorize`);
    authorize.search = new URLSearchParams({
      client_id: client.clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource: E2E_RESOURCE,
      scope: "files:read offline_access",
      state: "s1",
    }).toString();
    const authRes = await browser.fetch(authorize.toString());
    expect(authRes.status).toBe(302);
    const consentUrl = await loginForFlow(browser, app.baseUrl, locationOf(authRes, app.baseUrl));
    const consentPage = await browser.fetch(consentUrl.toString());
    expect(consentPage.status).toBe(200);
    const consentHtml = await consentPage.text();
    expect(consentHtml).toContain("Lumo Desktop");
    expect(consentHtml).not.toContain("has not been verified");
    const approve = await submitConsent(browser, app.baseUrl, consentUrl, "approve");
    const callback = locationOf(approve, app.baseUrl);
    expect(callback.origin + callback.pathname).toBe(redirectUri);
    const code = callback.searchParams.get("code")!;
    expect(code).toBeTruthy();

    const tokenRes = await fetch(`${app.baseUrl}/oauth/token`, {
      method: "POST",
      ...form({ grant_type: "authorization_code", code, redirect_uri: redirectUri, client_id: client.clientId, code_verifier: verifier }),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string };
    expect(tokens.refresh_token).toBeTruthy();

    const refreshRes = await fetch(`${app.baseUrl}/oauth/token`, {
      method: "POST",
      ...form({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.clientId }),
    });
    expect(refreshRes.status).toBe(200);
    expect((await findStaticClient(client.clientId))?.liveGrants).toBe(1);

    // Static clients never get the device grant.
    const device = await fetch(`${app.baseUrl}/oauth/device/code`, { method: "POST", ...form({ client_id: client.clientId, resource: E2E_RESOURCE, scope: "files:read" }) });
    expect(device.status).toBe(400);
    expect(((await device.json()) as { error: string }).error).toBe("unauthorized_client");
  });
});

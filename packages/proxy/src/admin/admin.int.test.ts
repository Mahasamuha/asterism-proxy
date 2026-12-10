import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../resource-servers/metadata.js", () => ({ fetchResourceMetadata: vi.fn() }));

import { prisma } from "../db.js";
import { fetchResourceMetadata } from "../resource-servers/metadata.js";
import { loadRegistry, lookupResourceServer } from "../resource-registry.js";
import { startApp, type StartedApp } from "../test-helpers/app.js";
import { disconnectDb, truncateAll } from "../test-helpers/db.js";
import { cookieClient, csrfFrom, form, type CookieClient } from "../test-helpers/http.js";
import { seedClient, seedGrant, seedLocalUser, seedResourceServer } from "../test-helpers/seed.js";
import { resetRateLimiters } from "../rate-limit.js";

const fetchMock = vi.mocked(fetchResourceMetadata);
const ID = "https://mcp.example.test/mcp";
const metadata = {
  resource: ID,
  resourceName: "Example MCP",
  scopes: [
    { name: "relay", description: "Use the relay", stepUp: false, shortLived: false, freshSignIn: false },
    { name: "admin", description: "Administer the relay", stepUp: true, shortLived: true, freshSignIn: false },
  ],
  scopesSupported: ["relay"],
  hasScopeDescriptions: true,
};

let app: StartedApp; // test env: local accounts on, OIDC off
beforeAll(async () => {
  app = await startApp();
});
beforeEach(async () => {
  await truncateAll();
  await loadRegistry();
  resetRateLimiters();
  fetchMock.mockReset().mockResolvedValue({ metadata, expiresAt: new Date(Date.now() + 3600_000) });
});
afterEach(() => vi.useRealTimers());
afterAll(async () => {
  await app.close();
  await disconnectDb();
});

const url = (p: string) => `${app.baseUrl}${p}`;

/** Visits `path` signed out, completes the local login and returns to the page. */
async function signIn(jar: CookieClient, username: string, password: string, entry = "/admin", returnTo = entry): Promise<void> {
  const redirect = await jar.fetch(url(entry));
  expect(redirect.status).toBe(302);
  const loginUrl = redirect.headers.get("location")!;
  expect(loginUrl).toMatch(/^\/auth\/login\?flow=/);
  const flow = new URL(loginUrl, app.baseUrl).searchParams.get("flow")!;
  const csrf = csrfFrom(await (await jar.fetch(url(loginUrl))).text());
  const login = await jar.fetch(url("/auth/login"), { method: "POST", ...form({ username, password, flow, csrf_token: csrf }) });
  expect(login.status).toBe(302);
  expect(login.headers.get("location")).toBe(returnTo);
}

async function adminJar(): Promise<CookieClient> {
  const { localUser, password } = await seedLocalUser({ username: "root" });
  await prisma.localUser.update({ where: { id: localUser.id }, data: { isAdmin: true } });
  const jar = cookieClient();
  await signIn(jar, "root", password);
  return jar;
}

/** Loads `page` for its CSRF token, then POSTs `fields` to `path`. */
async function post(jar: CookieClient, page: string, path: string, fields: Record<string, string>) {
  const csrf = csrfFrom(await (await jar.fetch(url(page))).text());
  return jar.fetch(url(path), { method: "POST", ...form({ csrf_token: csrf, ...fields }) });
}

describe("admin UI", () => {
  it("P0 a signed-in non-admin gets 403 and cannot change anything", async () => {
    const { password } = await seedLocalUser({ username: "alice" });
    const jar = cookieClient();
    const redirect = await jar.fetch(url("/grants"));
    const loginUrl = redirect.headers.get("location")!;
    const flow = new URL(loginUrl, app.baseUrl).searchParams.get("flow")!;
    const csrf = csrfFrom(await (await jar.fetch(url(loginUrl))).text());
    await jar.fetch(url("/auth/login"), { method: "POST", ...form({ username: "alice", password, flow, csrf_token: csrf }) });

    expect((await jar.fetch(url("/admin"))).status).toBe(403);
    expect((await jar.fetch(url("/grants"))).status).toBe(200);
    expect(await (await jar.fetch(url("/grants"))).text()).not.toContain('href="/admin"');
    // The admin check runs before the CSRF check, so any token will do; the
    // body pins the refusal to the admin check rather than a CSRF failure.
    const refused = await jar.fetch(url("/admin/clients/add"), { method: "POST", ...form({ csrf_token: "x", value: "evil.example.com" }) });
    expect(refused.status).toBe(403);
    expect(await refused.text()).toContain("not allowed to use the admin pages");
    expect(await prisma.deniedClient.count()).toBe(0);
  });

  it("an admin approves a server, sets a policy and sees both in the audit log; the registry follows", async () => {
    const jar = await adminJar();
    expect(await (await jar.fetch(url("/grants"))).text()).toContain('href="/admin"');
    const userId = (await prisma.localUser.findFirstOrThrow({ where: { username: "root" } })).userId;

    const preview = await post(jar, "/admin/resource-servers/new", "/admin/resource-servers/preview", { identifier: ID, internal: "on" });
    expect(preview.status).toBe(200);
    expect(await preview.text()).toContain("Use the relay");
    expect(fetchMock).toHaveBeenCalledWith(ID, expect.objectContaining({ internal: true }));
    expect(await prisma.resourceServer.count()).toBe(0);

    const approve = await post(jar, "/admin/resource-servers/new", "/admin/resource-servers/approve", { identifier: ID, internal: "on", display_name: "Relay", release_claims: "groups" });
    expect(approve.status).toBe(302);
    const row = await prisma.resourceServer.findUniqueOrThrow({ where: { identifier: ID } });
    expect(row).toMatchObject({ displayName: "Relay", internal: true, releaseClaims: ["groups"], approvedBy: `user:${userId}` });
    expect(approve.headers.get("location")).toBe(`/admin/resource-servers/${row.id}?notice=approved`);
    expect(lookupResourceServer(ID)?.name).toBe("Relay");

    const policy = await post(jar, `/admin/resource-servers/${row.id}`, `/admin/resource-servers/${row.id}/policy`, { scope: "relay", require_groups: "ops, sre", short_lived: "on", description: "" });
    expect(policy.status).toBe(302);
    expect(lookupResourceServer(ID)?.scopes.find((s) => s.name === "relay")).toMatchObject({ requireGroups: ["ops", "sre"], shortLived: true });

    const audit = await (await jar.fetch(url("/admin/audit"))).text();
    expect(audit).toContain("resource-server.approve");
    expect(audit).toContain("resource-server.scope-policy");
    expect(audit).toContain(`${ID}#relay`);
    expect(audit).toContain(`user:${userId}`);
    expect(audit.indexOf("scope-policy")).toBeLessThan(audit.indexOf("resource-server.approve")); // newest first

    const list = await (await jar.fetch(url("/admin/resource-servers"))).text();
    expect(list).toContain("Relay");
    expect(list).toContain("<td>relay</td>"); // gated scopes
  });

  describe("pending metadata", () => {
    const seedPending = () =>
      seedResourceServer({ identifier: ID, scopes: [{ name: "relay" }], pendingScopes: [{ name: "relay" }, { name: "wipe", freshSignIn: true }] });
    const fingerprintOf = async () => {
      const { getResourceServer } = await import("../resource-servers/service.js");
      return (await getResourceServer(ID)).pending!.fingerprint;
    };

    it("an admin sees the waiting changes, accepts them with the fingerprint shown, and the registry follows", async () => {
      const jar = await adminJar();
      const seeded = await seedPending();
      const userId = (await prisma.localUser.findFirstOrThrow({ where: { username: "root" } })).userId;
      expect(await (await jar.fetch(url("/admin/resource-servers"))).text()).toContain("changes waiting for approval");
      const page = await (await jar.fetch(url(`/admin/resource-servers/${seeded.id}`))).text();
      expect(page).toContain("New scope <code>wipe</code>");
      expect(page).toContain(`name="fingerprint" value="${await fingerprintOf()}"`);
      expect(lookupResourceServer(ID)!.scopes.map((x) => x.name)).toEqual(["relay"]);

      const res = await post(jar, `/admin/resource-servers/${seeded.id}`, `/admin/resource-servers/${seeded.id}/accept-metadata`, { fingerprint: await fingerprintOf() });
      expect(res.status).toBe(302);
      expect(res.headers.get("location")).toBe(`/admin/resource-servers/${seeded.id}?notice=accepted`);
      expect(lookupResourceServer(ID)!.scopes.find((x) => x.name === "wipe")).toMatchObject({ freshSignIn: true, shortLived: true });
      expect(await prisma.adminAuditLog.findFirstOrThrow({ where: { action: "resource-server.accept-metadata" } })).toMatchObject({ actor: `user:${userId}`, target: ID });
      expect(await (await jar.fetch(url(`/admin/resource-servers/${seeded.id}`))).text()).not.toContain("Changes waiting for approval");
    });

    it("a stale fingerprint shows the error and the pending list, and accepts nothing", async () => {
      const jar = await adminJar();
      const seeded = await seedPending();
      const res = await post(jar, `/admin/resource-servers/${seeded.id}`, `/admin/resource-servers/${seeded.id}/accept-metadata`, { fingerprint: "0000000000000000" });
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain("have changed since you reviewed them");
      expect(html).toContain("New scope <code>wipe</code>");
      expect(lookupResourceServer(ID)!.scopes.map((x) => x.name)).toEqual(["relay"]);
      expect(await prisma.adminAuditLog.count({ where: { action: "resource-server.accept-metadata" } })).toBe(0);
    });

    it("P0 accepting needs the CSRF token and a recent sign-in", async () => {
      const jar = await adminJar();
      const seeded = await seedPending();
      const path = `/admin/resource-servers/${seeded.id}/accept-metadata`;
      const fingerprint = await fingerprintOf();

      const noToken = await jar.fetch(url(path), { method: "POST", ...form({ fingerprint }) });
      expect(noToken.status).toBe(403);
      jar.cookies.delete("reauth");
      const stale = await post(jar, `/admin/resource-servers/${seeded.id}`, path, { fingerprint });
      expect(stale.status).toBe(401);
      expect(await stale.text()).toContain("/admin/reauth?return=");
      expect(lookupResourceServer(ID)!.scopes.map((x) => x.name)).toEqual(["relay"]);
      expect((await prisma.resourceServer.findUniqueOrThrow({ where: { identifier: ID } })).pendingMetadata).not.toBeNull();
    });
  });

  it("the client denylist can be added to and removed from, with audit rows", async () => {
    const jar = await adminJar();
    const added = await post(jar, "/admin/clients", "/admin/clients/add", { value: "evil.example.com", reason: "abuse" });
    expect(await added.text()).toContain("Denied domain evil.example.com");
    expect(await prisma.deniedClient.findMany({ select: { value: true, reason: true } })).toEqual([{ value: "evil.example.com", reason: "abuse" }]);
    expect(await (await jar.fetch(url("/admin/clients"))).text()).toContain("evil.example.com");

    await post(jar, "/admin/clients", "/admin/clients/remove", { value: "evil.example.com" });
    expect(await prisma.deniedClient.count()).toBe(0);
    expect((await prisma.adminAuditLog.findMany({ orderBy: { at: "asc" } })).map((r) => r.action)).toEqual(["denylist.add", "denylist.remove"]);
  });

  it("P0 the admin pages carry the strict CSP and framing headers", async () => {
    const jar = await adminJar();
    const res = await jar.fetch(url("/admin"));
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(await res.text()).not.toMatch(/<script|onclick=|onsubmit=/i);
  });

  it("P0 10 minutes after the password was entered a change is refused until the user enters it again", async () => {
    const { localUser, password } = await seedLocalUser({ username: "root" });
    await prisma.localUser.update({ where: { id: localUser.id }, data: { isAdmin: true } });
    const jar = cookieClient();
    await signIn(jar, "root", password);
    expect(jar.cookies.has("reauth")).toBe(true); // the password login left the marker

    // The session cookie is good for 7 days; only the reauth marker (10 minutes) goes stale.
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 11 * 60_000 });
    const stale = await post(jar, "/admin/clients", "/admin/clients/add", { value: "evil.example.com" });
    expect(stale.status).toBe(401);
    const staleHtml = await stale.text();
    expect(staleHtml).toContain("/admin/reauth?return=%2Fadmin%2Fclients");
    expect(await prisma.deniedClient.count()).toBe(0);
    expect((await jar.fetch(url("/admin/clients"))).status).toBe(200); // reading still works

    // The fresh sign-in is the password form, and returns to the page.
    await signIn(jar, "root", password, "/admin/reauth?return=%2Fadmin%2Fclients", "/admin/clients");
    const flow = await prisma.authorizationRequest.findFirstOrThrow({ orderBy: { createdAt: "desc" } });
    expect(flow.state).toBe("/admin/clients");
    const ok = await post(jar, "/admin/clients", "/admin/clients/add", { value: "evil.example.com" });
    expect(ok.status).toBe(200);
    expect(await prisma.deniedClient.count()).toBe(1);
  });

  it("P0 a session without a re-authentication marker (a new session cookie alone) cannot change anything", async () => {
    const jar = await adminJar();
    // What a silent upstream SSO sign-in leaves behind: a valid, brand new session and no reauth cookie.
    expect(jar.cookies.delete("reauth")).toBe(true);
    expect((await jar.fetch(url("/admin/clients"))).status).toBe(200);
    const refused = await post(jar, "/admin/clients", "/admin/clients/add", { value: "evil.example.com" });
    expect(refused.status).toBe(401);
    expect(await refused.text()).toContain("/admin/reauth?return=%2Fadmin%2Fclients");
    expect(await prisma.deniedClient.count()).toBe(0);
  });

  it("P0 another user's re-authentication marker does not make this session fresh", async () => {
    const jar = await adminJar();
    const other = await seedLocalUser({ username: "other" });
    await prisma.localUser.update({ where: { id: other.localUser.id }, data: { isAdmin: true } });
    const otherJar = cookieClient();
    await signIn(otherJar, "other", other.password);
    jar.cookies.set("reauth", otherJar.cookies.get("reauth")!);
    expect((await post(jar, "/admin/clients", "/admin/clients/add", { value: "evil.example.com" })).status).toBe(401);
    expect(await prisma.deniedClient.count()).toBe(0);
  });
});

describe("token-exchange policies", () => {
  const ACTOR = "https://module.example.test/mcp";
  const CLIENT = "https://module.example.test/client.json";
  let actorRowId: string;

  beforeEach(async () => {
    const actor = await seedResourceServer({ identifier: ACTOR, displayName: "Module", scopes: [{ name: "use" }] });
    actorRowId = actor.id;
    await seedResourceServer({ identifier: ID, displayName: "Relay", scopes: [{ name: "relay" }, { name: "wipe", freshSignIn: true }] });
    await loadRegistry();
  });

  const page = () => `/admin/resource-servers/${actorRowId}`;
  const create = (jar: CookieClient, over: Record<string, string> = {}) =>
    post(jar, page(), `${page()}/exchange-policies/create`, { target_resource: ID, actor_client_id: CLIENT, scopes: "relay", ...over });

  it("an admin adds, edits and removes a policy; each change is audited and deletes users' delegations", async () => {
    const jar = await adminJar();
    const userId = (await prisma.localUser.findFirstOrThrow({ where: { username: "root" } })).userId;

    const created = await create(jar);
    expect(created.status).toBe(302);
    expect(created.headers.get("location")).toBe(`${page()}?notice=policy-created`);
    const row = await prisma.exchangePolicy.findFirstOrThrow({});
    expect(row).toMatchObject({ actorResource: ACTOR, targetResource: ID, actorClientId: CLIENT, scopes: ["relay"], createdBy: `user:${userId}` });

    const html = await (await jar.fetch(url(page()))).text();
    expect(html).toContain("Relay");
    expect(html).toContain(CLIENT);

    // A delegation row for this target: editing or removing the policy deletes it, so users consent again.
    const user = await prisma.user.findFirstOrThrow({});
    const client = await seedClient({ clientId: CLIENT });
    const grant = await seedGrant({ userId: user.id, clientId: client.clientId, resource: ACTOR });
    const delegate = () => prisma.grantDelegation.create({ data: { grantId: grant.id, targetResource: ID, scopes: ["relay"] } });
    await delegate();

    const updated = await post(jar, page(), `${page()}/exchange-policies/${row.id}/update`, { actor_client_id: "https://module.example.test/other.json", scopes: "relay" });
    expect(updated.status).toBe(302);
    expect((await prisma.exchangePolicy.findUniqueOrThrow({ where: { id: row.id } })).actorClientId).toBe("https://module.example.test/other.json");
    expect(await prisma.grantDelegation.count()).toBe(0);

    await delegate();
    const confirm = await (await jar.fetch(url(`${page()}/exchange-policies/${row.id}/remove`))).text();
    expect(confirm).toContain("must consent again");
    expect(await prisma.exchangePolicy.count()).toBe(1);
    const removed = await post(jar, `${page()}/exchange-policies/${row.id}/remove`, `${page()}/exchange-policies/${row.id}/remove`, {});
    expect(removed.status).toBe(302);
    expect(await prisma.exchangePolicy.count()).toBe(0);
    expect(await prisma.grantDelegation.count()).toBe(0);

    const audits = await prisma.adminAuditLog.findMany({ where: { action: { startsWith: "exchange_policy." } }, orderBy: { at: "asc" } });
    expect(audits.map((a) => a.action)).toEqual(["exchange_policy.create", "exchange_policy.update", "exchange_policy.delete"]);
    expect(audits.every((a) => a.actor === `user:${userId}` && a.target === `${ACTOR} -> ${ID}`)).toBe(true);
    expect(audits[1]).toMatchObject({ before: { actorClientId: CLIENT }, after: { actorClientId: "https://module.example.test/other.json" } });
    expect(audits[2]!.before).toMatchObject({ scopes: ["relay"] });
  });

  it.each([
    ["a fresh-sign-in scope", { scopes: "wipe" }, /cannot be delegated/],
    ["an undeclared scope", { scopes: "nope" }, /not declared/],
    ["an unregistered target", { target_resource: "https://nope.example.test/mcp" }, /not a registered/],
    ["the actor as its own target", { target_resource: ACTOR }, /must differ/],
    ["an http actor client id", { actor_client_id: "http://module.example.test/client.json" }, /canonical form/],
    ["a non-canonical actor client id", { actor_client_id: "https://module.example.test/client.json#frag" }, /canonical form/],
  ])("refuses %s with a message on the page and stores nothing", async (_n, over, message) => {
    const jar = await adminJar();
    const res = await create(jar, over);
    expect(res.status).toBe(400);
    expect(await res.text()).toMatch(message);
    expect(await prisma.exchangePolicy.count()).toBe(0);
    expect(await prisma.adminAuditLog.count({ where: { action: "exchange_policy.create" } })).toBe(0);
  });

  it("a second policy for the same actor and target is refused with a message, not a 500", async () => {
    const jar = await adminJar();
    expect((await create(jar)).status).toBe(302);
    const dup = await create(jar, { actor_client_id: "https://module.example.test/second.json" });
    expect(dup.status).toBe(400);
    expect(await dup.text()).toContain("already exists");
    expect(await prisma.exchangePolicy.count()).toBe(1);
    expect(await prisma.adminAuditLog.count({ where: { action: "exchange_policy.create" } })).toBe(1);
  });

  it("P0 a non-admin, a missing CSRF token and a stale sign-in are all refused", async () => {
    const { password } = await seedLocalUser({ username: "alice" });
    const alice = cookieClient();
    await signIn(alice, "alice", password, "/grants");
    // The admin check runs before the CSRF check, so any token will do.
    const refused = await alice.fetch(url(`${page()}/exchange-policies/create`), { method: "POST", ...form({ csrf_token: "x", target_resource: ID, actor_client_id: CLIENT, scopes: "relay" }) });
    expect(refused.status).toBe(403);

    const jar = await adminJar();
    const noToken = await jar.fetch(url(`${page()}/exchange-policies/create`), { method: "POST", ...form({ target_resource: ID, actor_client_id: CLIENT, scopes: "relay" }) });
    expect(noToken.status).toBe(403);
    jar.cookies.delete("reauth");
    const stale = await create(jar);
    expect(stale.status).toBe(401);
    expect(await stale.text()).toContain("/admin/reauth?return=");
    expect(await prisma.exchangePolicy.count()).toBe(0);
  });
});

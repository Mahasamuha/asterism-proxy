import { randomUUID } from "node:crypto";
import { SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createVerifier } from "../../../asterism-verify/src/index.js";
import { cookieClient, csrfFrom, form, type CookieClient } from "../test-helpers/http.js";
import { deletePolicy } from "./exchange-policy.js";
import { jwksOf, makeEs256Key, type TestKey } from "../test-helpers/keys.js";
import { pkce, seedClient, seedResourceServer } from "../test-helpers/seed.js";
import { TEST_ISSUER_URL } from "../test-helpers/env.js";
import { E2E_REDIRECT_URI, E2E_RESOURCE, loginForFlow, locationOf, setupFirstAccount, submitConsent } from "../test-helpers/e2e-flow.js";

// The actor's jwks_uri is the only thing fetched over the network in this flow
// (both clients are seeded as cache rows), so only that fetch is faked.
const ACTOR_JWKS_URI = "https://module.example.test/jwks.json";
let actorKey: TestKey;
vi.mock("../clients/safe-fetch.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../clients/safe-fetch.js")>()),
  safeFetchJson: vi.fn(async (url: string) => {
    if (url !== ACTOR_JWKS_URI) throw new Error(`unexpected fetch in test: ${url}`);
    return jwksOf(actorKey);
  }),
}));

const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
// The module (actor) is a resource server for the user's client, and a client of asterism.
const MODULE_RESOURCE = E2E_RESOURCE;
const ACTOR_CLIENT = "https://module.example.test/client.json";
const TARGET = "https://constellation.example.test/mcp";
const USER_CLIENT = "https://client.example.test/e2e-client.json";

let app: { baseUrl: string; close: () => Promise<void> };
let db: typeof import("../db.js");

beforeAll(async () => {
  actorKey = await makeEs256Key();
  db = await import("../db.js");
  const { startApp } = await import("../test-helpers/app.js");
  app = await startApp();
});

afterAll(async () => {
  await app?.close();
  await db?.prisma.$disconnect();
});

beforeEach(async () => {
  const { truncateAll } = await import("../test-helpers/db.js");
  await truncateAll();
  await seedResourceServer({ identifier: MODULE_RESOURCE, displayName: "Orrery module", scopes: [{ name: "tools", description: "Use tools" }] });
  await seedResourceServer({
    identifier: TARGET,
    displayName: "Constellation",
    scopes: [{ name: "relay", description: "Relay files" }, { name: "admin", description: "Administer", stepUp: true }],
  });
  const { ensureActiveSigningKey } = await import("../crypto/signing-keys.js");
  await ensureActiveSigningKey();
  await seedClient({
    clientId: USER_CLIENT,
    metadata: {
      client_id: USER_CLIENT,
      client_name: "E2E client",
      redirect_uris: [E2E_REDIRECT_URI],
      grant_types: ["authorization_code", "refresh_token"],
      token_endpoint_auth_method: "none",
    },
  });
  await seedClient({
    clientId: ACTOR_CLIENT,
    metadata: {
      client_id: ACTOR_CLIENT,
      client_name: "Orrery module",
      redirect_uris: [],
      response_types: [],
      grant_types: [EXCHANGE],
      token_endpoint_auth_method: "private_key_jwt",
      jwks_uri: ACTOR_JWKS_URI,
    },
  });
  await addPolicy();
});

const removePolicy = async () => {
  const policy = await db.prisma.exchangePolicy.findFirstOrThrow();
  await deletePolicy(policy.id, "test");
};

const addPolicy = () =>
  db.prisma.exchangePolicy.create({
    data: { actorClientId: ACTOR_CLIENT, actorResource: MODULE_RESOURCE, targetResource: TARGET, scopes: ["relay"], createdBy: "test" },
  });

async function assertion(): Promise<string> {
  return new SignJWT({ jti: randomUUID() })
    .setProtectedHeader({ alg: "ES256", kid: actorKey.kid })
    .setIssuer(ACTOR_CLIENT)
    .setSubject(ACTOR_CLIENT)
    .setAudience(`${TEST_ISSUER_URL}/oauth/token`)
    .setIssuedAt()
    .setExpirationTime("60s")
    .sign(actorKey.privateKey);
}

async function exchange(subjectToken: string, extra: Record<string, string> = {}) {
  const res = await fetch(`${app.baseUrl}/oauth/token`, {
    method: "POST",
    ...form({
      grant_type: EXCHANGE,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TYPE,
      resource: TARGET,
      client_id: ACTOR_CLIENT,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await assertion(),
      ...extra,
    }),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** authorize → (login) → consent page → approve → code → token for the module. */
async function connect(browser: CookieClient): Promise<{ accessToken: string; consentPage: string }> {
  const { verifier, challenge } = pkce();
  const authorize = new URL(`${app.baseUrl}/oauth/authorize`);
  authorize.search = new URLSearchParams({
    client_id: USER_CLIENT,
    redirect_uri: E2E_REDIRECT_URI,
    response_type: "code",
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: MODULE_RESOURCE,
    scope: "tools",
    state: "s",
  }).toString();
  let next = locationOf(await browser.fetch(authorize.toString()), app.baseUrl);
  if (next.pathname === "/auth/login") next = await loginForFlow(browser, app.baseUrl, next);
  expect(next.pathname).toBe("/oauth/consent");
  const consentPage = await (await browser.fetch(next.toString())).text();
  const approved = await submitConsent(browser, app.baseUrl, next, "approve");
  const code = locationOf(approved, app.baseUrl).searchParams.get("code")!;
  const tokenRes = await fetch(`${app.baseUrl}/oauth/token`, {
    method: "POST",
    ...form({ grant_type: "authorization_code", code, redirect_uri: E2E_REDIRECT_URI, client_id: USER_CLIENT, code_verifier: verifier }),
  });
  expect(tokenRes.status).toBe(200);
  return { accessToken: ((await tokenRes.json()) as { access_token: string }).access_token, consentPage };
}

async function postFromGrantsPage(browser: CookieClient, path: string): Promise<Response> {
  const page = await browser.fetch(`${app.baseUrl}/grants`);
  return browser.fetch(`${app.baseUrl}${path}`, { method: "POST", ...form({ csrf_token: csrfFrom(await page.text()) }) });
}

const verifierConfig = () => ({ issuer: TEST_ISSUER_URL, audience: TARGET, jwksUri: `${app.baseUrl}/.well-known/jwks.json` });
const targetVerifier = () => createVerifier({ ...verifierConfig(), allowedActors: [ACTOR_CLIENT] });

describe("token exchange, end to end", () => {
  it("consents, exchanges, verifies at the target, and stops at every revocation", async () => {
    const browser = cookieClient();
    await setupFirstAccount(browser, app.baseUrl);
    browser.cookies.clear();

    // Consent lists the reach, and approving records the delegation.
    const { accessToken, consentPage } = await connect(browser);
    expect(consentPage).toContain("can also reach");
    expect(consentPage).toContain("Constellation");
    expect(consentPage).toContain("Relay files");
    expect(consentPage).not.toContain("Administer"); // step-up scopes are never delegable
    const user = await db.prisma.localUser.findFirstOrThrow();

    // The module exchanges the user's token; Constellation sees the user, the
    // original client and the module as actor.
    const ok = await exchange(accessToken);
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer", scope: "relay" });
    expect(ok.body).not.toHaveProperty("refresh_token");
    expect(ok.body["expires_in"]).toBeLessThanOrEqual(300);
    const principal = await targetVerifier().verify(ok.body["access_token"] as string);
    expect(principal.subject).toBe(user.userId);
    expect(principal.clientId).toBe(USER_CLIENT);
    expect(principal.actor).toEqual({ sub: ACTOR_CLIENT });
    expect(principal.scopes).toEqual(["relay"]);
    expect(principal.expiresAt.getTime() - Date.now()).toBeLessThanOrEqual(300_000);

    // A resource server that has not opted in to the actor rejects the delegated token.
    await expect(createVerifier(verifierConfig()).verify(ok.body["access_token"] as string)).rejects.toMatchObject({ reason: "actor_not_allowed" });
    await expect(createVerifier({ ...verifierConfig(), allowedActors: ["https://other.example.test/client.json"] }).verify(ok.body["access_token"] as string)).rejects.toMatchObject({ reason: "actor_not_allowed" });

    // An exchanged token can't be exchanged again, and the actor must authenticate.
    expect((await exchange(ok.body["access_token"] as string)).body["error"]).toBe("invalid_grant");
    expect((await exchange(accessToken, { client_assertion: "" })).body["error"]).toBe("invalid_client");

    // Revoking just the delegation at /grants stops the exchange.
    const grant = await db.prisma.grant.findFirstOrThrow({ include: { delegations: true } });
    expect(grant.delegations).toHaveLength(1);
    expect((await postFromGrantsPage(browser, `/grants/${grant.id}/delegations/${grant.delegations[0]!.id}/revoke`)).status).toBe(302);
    expect(await exchange(accessToken)).toMatchObject({ status: 400, body: { error: "invalid_grant", error_description: "consent required" } });

    // Consenting again brings it back.
    const second = await connect(browser);
    expect((await exchange(second.accessToken)).status).toBe(200);

    // Removing the policy stops it and drops the delegations, so re-adding it needs consent again.
    await removePolicy();
    expect((await exchange(second.accessToken)).body["error"]).toBe("invalid_target");
    await addPolicy();
    expect(await exchange(second.accessToken)).toMatchObject({ status: 400, body: { error: "invalid_grant", error_description: "consent required" } });
    const fourth = await connect(browser);
    expect((await exchange(fourth.accessToken)).status).toBe(200);

    // Revoking the grant stops it, even though the subject token is still unexpired.
    expect((await postFromGrantsPage(browser, `/grants/${grant.id}/revoke`)).status).toBe(302);
    expect(await exchange(fourth.accessToken)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });

    // Re-approving the revoked grant while the policy is gone must not resurrect
    // the old delegation: restoring the policy afterwards still needs consent.
    await removePolicy();
    const third = await connect(browser);
    expect(third.consentPage).not.toContain("can also reach");
    expect(await db.prisma.grantDelegation.count()).toBe(0);
    await addPolicy();
    expect((await exchange(third.accessToken)).body["error_description"]).toBe("consent required");
  });
});

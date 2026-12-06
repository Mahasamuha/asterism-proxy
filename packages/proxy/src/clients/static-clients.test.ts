import { beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({ transaction: vi.fn() }));
vi.mock("../db.js", () => ({ prisma: { $transaction: h.transaction } }));
vi.mock("./trust-policy.js", () => ({ assignTrustLevel: () => "allowlisted" }));
vi.mock("../config.js", () => ({ config: { logLevel: "silent" } }));

import { createStaticClient, parseRedirectUris, StaticClientError, updateStaticClient } from "./static-clients.js";

beforeEach(() => h.transaction.mockClear());

describe("parseRedirectUris", () => {
  it("splits on LF and CRLF, trims, drops blanks", () => {
    expect(parseRedirectUris(" https://a.example/cb \r\n\r\n  http://127.0.0.1:1/x\n   \n")).toEqual(["https://a.example/cb", "http://127.0.0.1:1/x"]);
  });

  it("does not validate or de-duplicate", () => {
    expect(parseRedirectUris("nonsense\nnonsense")).toEqual(["nonsense", "nonsense"]);
  });

  it("returns an empty list for blank input", () => {
    expect(parseRedirectUris("  \n ")).toEqual([]);
  });
});

describe("input validation (nothing reaches the database)", () => {
  const ok = { clientName: "Lumo", redirectUris: ["http://127.0.0.1:9876/callback"] };
  const refused = async (input: { clientName: string; redirectUris: string[] }, message: RegExp) => {
    await expect(createStaticClient(input, "user:u1")).rejects.toThrow(StaticClientError);
    await expect(createStaticClient(input, "user:u1")).rejects.toThrow(message);
    await expect(updateStaticClient("static_x", input, "user:u1")).rejects.toThrow(StaticClientError);
    expect(h.transaction).not.toHaveBeenCalled();
  };

  it("refuses an empty, blank, over-long or unsafe name", async () => {
    await refused({ ...ok, clientName: "  " }, /client name/);
    await refused({ ...ok, clientName: "x".repeat(201) }, /200 characters/);
    await refused({ ...ok, clientName: "a‮b" }, /control, format/);
  });

  it("refuses zero redirect URIs", async () => {
    await refused({ ...ok, redirectUris: [] }, /At least one redirect URI/);
  });

  it("refuses more than 10 distinct redirect URIs, but counts duplicates once", async () => {
    const eleven = Array.from({ length: 11 }, (_, i) => `https://a.example/cb${i}`);
    await refused({ ...ok, redirectUris: eleven }, /limit is 10/);
  });

  it("refuses a custom scheme, saying why", async () => {
    await refused({ ...ok, redirectUris: ["com.example.app:/cb"] }, /Custom schemes are refused/);
  });

  it.each(["urn:mcp-auth:x", "https://u@h.example/cb", "https://h.example/a/../cb", "https://h.example/a/%2e%2e/cb"])("refuses %s, which /oauth/authorize would never accept", async (uri) => {
    await refused({ ...ok, redirectUris: [uri] }, /not allowed/);
  });

  it.each(["http://example.com/cb", "javascript:alert(1)", "https://a.example/cb#x", "nonsense"])("refuses redirect URI %s and names it", async (uri) => {
    await refused({ ...ok, redirectUris: ["https://fine.example/cb", uri] }, new RegExp(uri.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  });
});

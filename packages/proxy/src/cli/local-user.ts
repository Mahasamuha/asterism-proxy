/* eslint-disable no-console -- operator CLI; stdout/stderr is its interface */
// Operator CLI for local accounts (§T7). There is deliberately no web admin UI.
//
//   pnpm --filter @mcp-auth/proxy local-user add <username>
//   pnpm --filter @mcp-auth/proxy local-user deactivate <username>
//   pnpm --filter @mcp-auth/proxy local-user list
//   pnpm --filter @mcp-auth/proxy local-user set-admin <username> on|off
//
// In the production container (no tsx, no src/), use the asterism-cli wrapper:
//   docker compose exec asterism-proxy asterism-cli local-user add <username>
//
// `add` reads the password from stdin, never argv (which leaks via ps and shell
// history). On a TTY it prompts twice with echo off; otherwise (piped, for
// scripting, e.g. docker compose exec -T) it reads one line.
// `deactivate` sets LocalUser.isActive=false and revokes the user's grants and
// refresh tokens; existing session cookies stop validating immediately (see
// identity/session.ts). `set-admin` marks a local account as an administrator of
// asterism (for the future admin UI); it can only be set here, never over the web.
// Never prints passwords or hashes.
import readline from "node:readline";
import { Writable } from "node:stream";
import { prisma } from "../db.js";
import { writeAudit } from "../admin/audit.js";
import { revokeGrantsWhere } from "../oauth/revoke-grants.js";
import { createLocalUser, normalizeUsername } from "../identity/local-accounts.js";
import { passwordProblem } from "../identity/password-policy.js";

const USAGE = `Usage:
  local-user add <username>      (password read from stdin)
  local-user deactivate <username>
  local-user list
  local-user set-admin <username> on|off`;

/** Reads one line from stdin. With a TTY, shows `prompt` and suppresses echo. */
function readLine(prompt: string): Promise<string> {
  const tty = process.stdin.isTTY === true;
  return new Promise((resolve, reject) => {
    let muted = false;
    // Output is routed through this writer so the typed characters can be dropped
    // while the prompt itself still prints.
    const output = new Writable({
      write(chunk: Buffer, _enc, cb) {
        if (!muted) process.stderr.write(chunk);
        cb();
      },
    });
    const rl = readline.createInterface({
      input: process.stdin,
      output: tty ? output : undefined,
      terminal: tty,
    });
    let answered = false;
    rl.once("line", (line) => {
      answered = true;
      rl.close();
      if (tty) process.stderr.write("\n");
      resolve(line);
    });
    rl.once("close", () => {
      if (!answered) reject(new Error("No password provided on stdin"));
    });
    if (tty) {
      rl.setPrompt(prompt);
      rl.prompt();
      muted = true;
    }
  });
}

async function readPassword(): Promise<string> {
  const first = await readLine("Password: ");
  if (process.stdin.isTTY === true) {
    const second = await readLine("Confirm password: ");
    if (first !== second) throw new Error("Passwords do not match");
  }
  return first;
}

async function add(rawUsername: string): Promise<void> {
  const username = normalizeUsername(rawUsername);
  if (!username) throw new Error("Username must not be empty");
  const password = await readPassword();
  const problem = passwordProblem(password);
  if (problem) throw new Error(`Password ${problem}`);
  if (await prisma.localUser.findUnique({ where: { username }, select: { id: true } })) {
    throw new Error(`Username "${username}" is already taken`);
  }
  await createLocalUser(username, password);
  console.log(`Created local user ${username}`);
}

async function deactivate(rawUsername: string): Promise<void> {
  const username = normalizeUsername(rawUsername);
  const now = new Date();
  // One transaction: a deactivated user must not keep working grants or
  // refresh tokens (the token endpoint also checks, but revoking makes it final).
  const result = await prisma.$transaction(async (tx) => {
    const row = await tx.localUser.findUnique({ where: { username }, select: { userId: true, isActive: true } });
    if (!row) return null;
    await tx.localUser.update({ where: { username }, data: { isActive: false } });
    // Bump both epochs so session and device cookies issued before this stay dead even if the account is reactivated.
    await tx.user.update({ where: { id: row.userId }, data: { sessionEpoch: { increment: 1 }, deviceEpoch: { increment: 1 } } });
    const g = await revokeGrantsWhere(tx, { userId: row.userId }, now);
    // Live tokens whose grant was already revoked (or that match no grant) are
    // not reached by the grant-based revoke; the old code revoked every live
    // token of the user, so keep doing that.
    const strays = await tx.refreshToken.updateMany({ where: { userId: row.userId, revokedAt: null }, data: { revokedAt: now } });
    const counts = { grants: g.grants, tokens: g.tokens + strays.count };
    await writeAudit(tx, {
      actor: "cli",
      action: "local-user.deactivate",
      target: username,
      before: { isActive: row.isActive },
      after: { isActive: false, grantsRevoked: counts.grants, refreshTokensRevoked: counts.tokens },
    });
    return counts;
  });
  if (!result) throw new Error(`No local user "${username}"`);
  console.log(`Deactivated ${username}; existing sessions are rejected immediately.`);
  console.log(`Revoked ${result.grants} grant(s) and ${result.tokens} refresh token(s).`);
  console.log("Outstanding access tokens remain valid until they expire (at most 15 minutes).");
}

async function setAdmin(rawUsername: string, flag: string): Promise<void> {
  if (flag !== "on" && flag !== "off") throw new Error('set-admin takes "on" or "off"');
  const username = normalizeUsername(rawUsername);
  const isAdmin = flag === "on";
  await prisma.$transaction(async (tx) => {
    const row = await tx.localUser.findUnique({ where: { username }, select: { isAdmin: true } });
    if (!row) throw new Error(`No local user "${username}"`);
    await tx.localUser.update({ where: { username }, data: { isAdmin } });
    await writeAudit(tx, { actor: "cli", action: "local-user.set-admin", target: username, before: { isAdmin: row.isAdmin }, after: { isAdmin } });
  });
  console.log(`${username} is ${isAdmin ? "now" : "no longer"} an administrator.`);
}

async function list(): Promise<void> {
  const rows = await prisma.localUser.findMany({ orderBy: { createdAt: "asc" } });
  if (rows.length === 0) {
    console.log("No local users.");
    return;
  }
  for (const r of rows) {
    console.log(
      `${r.createdAt.toISOString()}  ${r.isActive ? "active  " : "inactive"}  ${r.username}${r.isAdmin ? "  [admin]" : ""}` +
        `  (last login ${r.lastLoginAt ? r.lastLoginAt.toISOString() : "never"})`
    );
  }
}

async function main(): Promise<number> {
  const [command, username, flag] = process.argv.slice(2);
  if (command === "add" && username) await add(username);
  else if (command === "deactivate" && username) await deactivate(username);
  else if (command === "set-admin" && username && flag) await setAdmin(username, flag);
  else if (command === "list") await list();
  else {
    console.error(USAGE);
    return 1;
  }
  return 0;
}

let code = 1;
try {
  code = await main();
} catch (err) {
  console.error(`Error: ${(err as Error).message}`);
} finally {
  await prisma.$disconnect();
}
process.exitCode = code;

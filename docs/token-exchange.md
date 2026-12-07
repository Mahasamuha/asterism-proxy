# Token exchange (on-behalf-of)

Asterism implements RFC 8693 token exchange so that a proxying MCP server
(an *actor*, e.g. an Orrery module in front of Constellation) can call an
upstream resource server as the user without forwarding the user's token.
The MCP spec forbids forwarding: the user's token is addressed to the actor,
not to the upstream.

## How it works

1. A user connects a client (e.g. claude.ai) to the actor's resource. The
   consent page lists, under "<client>, through <actor>, can also reach on
   your behalf", every upstream the operator allows for that actor. Approving records one
   *delegation* per upstream on the user's grant.
2. The actor receives the user's access token (`aud` = the actor's resource)
   and POSTs it to `/oauth/token`:

   ```
   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
   subject_token=<the user's access token>
   subject_token_type=urn:ietf:params:oauth:token-type:access_token
   resource=<upstream resource identifier>      (or audience=)
   scope=<optional subset>
   client_id=<actor's CIMD URL>
   client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
   client_assertion=<private_key_jwt assertion>
   ```
3. Asterism answers with a token for the upstream: same `sub`, `client_id`
   = the user's original client, `act: { "sub": "<actor client_id>" }`,
   scopes = delegation ∩ policy ∩ what the user still qualifies for. It lives
   at most 5 minutes and never longer than the subject token. There is no
   refresh token; the actor exchanges again from a fresh subject token.

Resource servers using `@mahasamuha/asterism-verify` 0.4.0 or later see the
actor as `principal.actor`. Delegated tokens are opt-in: asterism-verify rejects
any token with an `act` claim (reason `actor_not_allowed`) unless the verifier is
configured with `allowedActors: ["<actor client id>"]`.

## What every exchange checks

The actor client authenticates with `private_key_jwt` and declares the grant
type; the optional `requested_token_type` must be the access-token type
(`urn:ietf:params:oauth:token-type:access_token`); the subject token is one Asterism signed (`typ: at+jwt`), unexpired,
with at least 30 seconds left and no `act` claim (no chains); an operator
policy exists for (subject's audience, target) naming this actor; the user's
grant behind the subject token is live and the user active; the user has a
delegation for the target. Revoking the grant or the delegation at `/grants`,
or removing the policy, takes effect on the next exchange. Exchanged tokens
already issued stay valid until they expire (at most 5 minutes).

## Setting up an actor

1. **Register the actor's resource** like any resource server (admin UI or
   `asterism-cli resource-server approve <identifier>`).
2. **Publish the actor's client metadata document** (CIMD) at an https URL.
   An exchange-only client looks like:

   ```json
   {
     "client_id": "https://module.example/client.json",
     "client_name": "Orrery Constellation module",
     "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
     "token_endpoint_auth_method": "private_key_jwt",
     "jwks_uri": "https://module.example/jwks.json"
   }
   ```

   It must omit `redirect_uris` (or leave it empty), and the same for
   `response_types`; it never runs `/oauth/authorize`.
   Public clients cannot be actors.
3. **Add a policy**: admin UI, the actor's resource-server page, "Token
   exchange". Pick the target, enter the actor's client id (canonical https
   URL) and the scopes to allow. Step-up, short-lived and fresh-sign-in scopes
   cannot be delegated. Every change is in the audit log
   (`exchange_policy.create|update|delete`).
4. **Users reconnect.** Existing grants have no delegations; until a user
   goes through consent again, the exchange answers
   `invalid_grant` / `consent required`.

Editing or removing a policy deletes the users' delegations for it, so users
must consent again after any change (including after re-adding a removed
policy). Removing a policy is the off switch.

## Contract for actors

- **Cache exchanged tokens** per (user, target) until shortly before
  `expires_in`. Exchanging on every upstream call will hit the token
  endpoint's rate limit.
- **Near expiry:** a subject token with under 30 seconds left is refused with
  `invalid_grant` / `subject token near expiry`. Answer your own client with
  `401` and `WWW-Authenticate: Bearer error="invalid_token"` (not a tool
  error), so it refreshes and retries.
- **`consent required`:** the user has no delegation for that target. Tell the
  user to reconnect the client to the actor.
- **`invalid_target`:** no policy for this actor and target (or the target is
  not registered; the two are indistinguishable). An operator problem, not a
  user one.

## Errors

| Error | Meaning |
|---|---|
| `invalid_request` | Missing or malformed parameters; `actor_token` sent; `resource` and `audience` differ. |
| `invalid_client` | Client unknown or assertion failed. |
| `unauthorized_client` | Not a `private_key_jwt` client, or the grant type isn't in its metadata. |
| `invalid_grant` | Subject token invalid, expired, delegated, or near expiry; grant revoked; user deactivated; no delegation (`consent required`). |
| `invalid_target` | Refused after client authentication, with the same "This client may not exchange for that resource" description whether the target is unregistered or has no policy for this actor. |
| `invalid_scope` | Requested scope outside what is allowed, or nothing allowed. |

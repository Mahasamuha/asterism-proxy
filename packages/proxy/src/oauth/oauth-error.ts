/** An OAuth protocol error (RFC 6749 §5.2 shape). Throw it from a handler and
 * the error boundary (../error-boundary.ts) answers with `status` and
 * `{ error, error_description }`, so handlers don't repeat the response. */
export class OAuthError extends Error {
  readonly error: string;
  readonly description?: string;
  readonly status: number;

  constructor(error: string, description?: string, status = 400) {
    super(description ? `${error}: ${description}` : error);
    this.name = "OAuthError";
    this.error = error;
    this.description = description;
    this.status = status;
  }
}

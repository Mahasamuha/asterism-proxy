/** Whether a scope may be delegated through token exchange. Step-up and
 * fresh-sign-in scopes are folded into `shortLived` (by the registry and by the admin
 * service's status), so this one flag is the whole rule. The single place it
 * is decided: policy validation, the consent page, the admin form and the
 * exchange itself all call this. */
export function isDelegableScope(scope: { shortLived: boolean }): boolean {
  return !scope.shortLived;
}

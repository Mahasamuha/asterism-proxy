import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", "**/src/generated/**"] },

  js.configs.recommended,
  ...tseslint.configs.recommended,

  {
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
      ],
      "no-console": "warn",
      // Errors reach the logs only as `err`, so the logger's serializer (logger.ts)
      // picks the fields. Any other spelling skips it and can log a response body,
      // headers or query arguments.
      "no-restricted-syntax": [
        "error",
        {
          selector: `CallExpression[callee.object.name=/^(log|logger)$/] > ObjectExpression > Property[key.name=/^(error|cause|e)$/]`,
          message: "Log errors as `{ err }` so the logger's serializer applies; `error`, `cause` and `e` keys bypass it.",
        },
        {
          selector: `CallExpression[callee.object.name=/^(log|logger)$/] > ObjectExpression > Property[key.value=/^(error|cause|e)$/]`,
          message: "Log errors as `{ err }` so the logger's serializer applies; `error`, `cause` and `e` keys bypass it.",
        },
        {
          selector: `CallExpression[callee.object.name=/^(log|logger)$/] > ObjectExpression > Property[key.name="err"]:not([value.type="Identifier"])`,
          message: "Log errors as `{ err }` so the logger's serializer applies; do not pass `err: <expression>` (e.g. err.message).",
        },
      ],
      // Client authentication happens in authenticateClient() only; calling the
      // lower-level function directly skips client resolution and the OAuthError
      // contract. Tests (below) may import it to mock or exercise it.
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["**/client-assertion.js"],
              importNames: ["authenticateConfidentialClient"],
              message: "Use authenticateClient() from client-assertion.js; it is the single place client authentication happens.",
            },
          ],
        },
      ],
    },
  },

  {
    files: ["**/*.test.ts"],
    rules: { "no-restricted-imports": "off" },
  },
);

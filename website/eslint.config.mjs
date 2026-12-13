import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  globalIgnores([
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Generated at build time by scripts/copy-demo.mjs and scripts/copy-docs-assets.mjs.
    "public/demo/**",
    "public/docs-assets/**",
  ]),
]);

export default eslintConfig;

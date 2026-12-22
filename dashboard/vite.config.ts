/// <reference types="vitest/config" />
import { existsSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";

const here = fileURLToPath(new URL(".", import.meta.url));
// The production build is served by `chaos-kitten serve` (FastAPI).
const SERVER_STATIC_DIR = fileURLToPath(new URL("../chaos_kitten/server/static", import.meta.url));
const DEMO_DIR = fileURLToPath(new URL("./dist-demo", import.meta.url));

/**
 * `emptyOutDir` wipes the server's static directory, including the
 * `.gitkeep` that keeps it in git; put it back after every build.
 */
function keepGitkeep(dir: string): Plugin {
  return {
    name: "chaos-kitten:keep-gitkeep",
    apply: "build",
    closeBundle() {
      // Append mode creates the file if missing and never truncates it.
      if (existsSync(dir)) writeFileSync(path.join(dir, ".gitkeep"), "", { flag: "a" });
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, here, "");
  const isDemo = mode === "demo";
  const apiTarget = env.CHAOS_KITTEN_API ?? "http://127.0.0.1:8484";

  return {
    // The demo is hosted on arbitrary static paths (e.g. /demo/ on the website),
    // so it uses relative asset URLs + hash routing; the real app lives at "/".
    base: isDemo ? (env.VITE_BASE ?? "./") : "/",
    plugins: [react(), tailwindcss(), ...(isDemo ? [] : [keepGitkeep(SERVER_STATIC_DIR)])],
    // Components copied from BoardUI keep its import paths (see src/boardui/README.md).
    resolve: { alias: { "@": path.join(here, "src/boardui") } },
    // The sample-data switches live here, not in `.env.demo` / `.env.mock` files:
    // `.env.*` is git-ignored, so a clean checkout would silently call a missing server.
    define: {
      ...(isDemo || mode === "mock" ? { "import.meta.env.VITE_MOCK": JSON.stringify("1") } : {}),
      ...(isDemo ? { "import.meta.env.VITE_ROUTER": JSON.stringify("hash") } : {}),
    },
    build: {
      outDir: isDemo ? DEMO_DIR : SERVER_STATIC_DIR,
      emptyOutDir: true,
      sourcemap: false,
      chunkSizeWarningLimit: 700,
      // Libraries change less often than the app: a chunk of their own stays cached.
      // (The font the demo's sample report embeds belongs with the demo data instead.)
      rolldownOptions: { output: { codeSplitting: { groups: [{ name: "vendor", test: /node_modules(?!.*\.woff2)/ }] } } },
    },
    server: {
      port: 5173,
      proxy: {
        "/api": { target: apiTarget, changeOrigin: false },
      },
    },
    preview: {
      proxy: {
        "/api": { target: apiTarget, changeOrigin: false },
      },
    },
    test: {
      environment: "jsdom",
      globals: false,
      setupFiles: ["./src/test/setup.ts"],
      include: ["src/**/*.test.{ts,tsx}"],
      css: false,
      restoreMocks: true,
    },
  };
});

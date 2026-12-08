/// <reference types="vitest/config" />
import { fileURLToPath } from "node:url";

import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

const here = fileURLToPath(new URL(".", import.meta.url));
// The production build is served by `chaos-kitten serve` (FastAPI).
const SERVER_STATIC_DIR = fileURLToPath(new URL("../chaos_kitten/server/static", import.meta.url));
const DEMO_DIR = fileURLToPath(new URL("./dist-demo", import.meta.url));

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, here, "");
  const isDemo = mode === "demo";
  const apiTarget = env.CHAOS_KITTEN_API ?? "http://127.0.0.1:8484";

  return {
    // The demo is hosted on arbitrary static paths (e.g. /demo/ on the website),
    // so it uses relative asset URLs + hash routing; the real app lives at "/".
    base: isDemo ? (env.VITE_BASE ?? "./") : "/",
    plugins: [react(), tailwindcss()],
    build: {
      outDir: isDemo ? DEMO_DIR : SERVER_STATIC_DIR,
      emptyOutDir: true,
      sourcemap: false,
      chunkSizeWarningLimit: 700,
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

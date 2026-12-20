// Shared helpers for the dev-only screenshot scripts (Playwright is not a
// website dependency: run them with NODE_PATH=$(npm root -g) or via npx -p playwright).
import { statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const MAX_BYTES = 400 * 1024;

export function loadPlaywright(script) {
  try {
    return require("playwright");
  } catch {
    console.error(`Playwright is not installed. Try: NODE_PATH=$(npm root -g) node scripts/${script} ...`);
    process.exit(2);
  }
}

export function argValue(name, fallback) {
  const argv = process.argv.slice(2);
  const index = argv.indexOf(`--${name}`);
  return index === -1 ? fallback : argv[index + 1];
}

/** Encode a PNG buffer as WebP inside Chromium (no native image dependencies). */
async function toWebp(converter, png, quality) {
  const b64 = await converter.evaluate(
    async ({ data, q }) => {
      const raw = atob(data);
      const bytes = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
      const bitmap = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
      canvas.getContext("2d").drawImage(bitmap, 0, 0);
      const webp = new Uint8Array(await (await canvas.convertToBlob({ type: "image/webp", quality: q })).arrayBuffer());
      let binary = "";
      for (let i = 0; i < webp.length; i += 0x8000) binary += String.fromCharCode(...webp.subarray(i, i + 0x8000));
      return btoa(binary);
    },
    { data: png.toString("base64"), q: quality },
  );
  return Buffer.from(b64, "base64");
}

/** Save a PNG screenshot as WebP (<= 400 KB, lowering quality if needed). */
export async function saveWebp(converter, png, file) {
  let quality = 0.86;
  let webp = await toWebp(converter, png, quality);
  while (webp.length > MAX_BYTES && quality > 0.5) {
    quality -= 0.06;
    webp = await toWebp(converter, png, quality);
  }
  writeFileSync(file, webp);
  console.log(`[screenshots] ${path.relative(root, file)}  ${(statSync(file).size / 1024).toFixed(0)} KB (q=${quality.toFixed(2)})`);
}

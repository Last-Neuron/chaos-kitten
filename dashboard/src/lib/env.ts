/** Build-time switches (Vite replaces `import.meta.env.*` statically). */
export const IS_MOCK = import.meta.env.VITE_MOCK === "1";
export const USE_HASH_ROUTER = import.meta.env.VITE_ROUTER === "hash";

export const REPO_URL = "https://github.com/Last-Neuron/chaos-kitten";
export const ISSUES_URL = `${REPO_URL}/issues`;
export const DOCS_URL = "https://chaos-kitten.vercel.app/docs";
export const WEBSITE_URL = "https://chaos-kitten.vercel.app";
export const OWASP_API_TOP10_URL = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/";

/** Resolve a file from `public/` against the configured base ("/" or "./"). */
export function publicAsset(name: string): string {
  return `${import.meta.env.BASE_URL}${name}`;
}

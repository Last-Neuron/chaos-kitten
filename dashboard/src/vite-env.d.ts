/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "1" → use the in-browser mock backend (demo/screenshots). */
  readonly VITE_MOCK?: string;
  /** "hash" → HashRouter (static hosting of the demo build). */
  readonly VITE_ROUTER?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

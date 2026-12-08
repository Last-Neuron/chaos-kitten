import { readStorage, writeStorage } from "../lib/storage";

const KEY = "chaos-kitten.token";
type Listener = (token: string | null) => void;
const listeners = new Set<Listener>();

/** API token for servers started with `--token` (kept in localStorage). */
export const tokenStore = {
  get(): string | null {
    const value = readStorage(KEY);
    return value && value.trim() ? value.trim() : null;
  },
  set(token: string | null): void {
    writeStorage(KEY, token?.trim() ? token.trim() : null);
    for (const l of listeners) l(tokenStore.get());
  },
  subscribe(listener: Listener): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
};

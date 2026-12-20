import { readSession, readStorage, writeSession, writeStorage } from "../lib/storage";

/**
 * The API token of a server started with a token (`chaos-kitten serve`
 * generates one by default and prints `http://127.0.0.1:8484/#token=…`).
 *
 * * It arrives in the URL **fragment**, which browsers never send to the
 *   server: {@link adoptTokenFromLocation} reads it once at startup, keeps it
 *   in `sessionStorage` (this tab only) and removes it from the address bar.
 * * It is sent as `Authorization: Bearer <token>` on every API call, the event
 *   stream included, and never put in a URL by the dashboard.
 */
const KEY = "chaos-kitten.token";

type Listener = (token: string | null) => void;
const listeners = new Set<Listener>();

function clean(value: string | null | undefined): string | null {
  const token = value?.trim();
  if (!token) return null;
  return token;
}

export const tokenStore = {
  get(): string | null {
    return clean(readSession(KEY));
  },
  set(token: string | null): void {
    writeSession(KEY, clean(token));
    for (const l of listeners) l(tokenStore.get());
  },
  subscribe(listener: Listener): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
};

/**
 * The token in a URL fragment such as `#token=abc` (or `#a=1&token=abc`).
 * Hash-router fragments (`#/scans`) never count.
 */
export function tokenFromFragment(hash: string): string | null {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!raw || raw.startsWith("/")) return null;
  try {
    return clean(new URLSearchParams(raw).get("token"));
  } catch {
    return null;
  }
}

/**
 * What the user pasted into the token prompt: the bare token, or the whole
 * dashboard link printed by `chaos-kitten serve` (`…/#token=abc`).
 */
export function tokenFromInput(input: string): string | null {
  const text = input.trim();
  const hashAt = text.indexOf("#");
  if (/^https?:\/\//i.test(text) || (hashAt >= 0 && text.slice(hashAt).startsWith("#token="))) {
    return hashAt >= 0 ? tokenFromFragment(text.slice(hashAt)) : null;
  }
  return clean(text);
}

/** The fragment without its `token` parameter (`""` when nothing else is left). */
function fragmentWithoutToken(hash: string): string {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  params.delete("token");
  const rest = params.toString();
  return rest ? `#${rest}` : "";
}

/**
 * Run once before the router starts: move a `#token=` fragment into
 * `sessionStorage` and strip it from the address bar (`history.replaceState`,
 * so it is not left in the back/forward history either). Also moves a token
 * saved by older dashboards from `localStorage` into this tab's session and
 * deletes the persistent copy. Returns whether a fragment token was adopted.
 */
export function adoptTokenFromLocation(
  location: Pick<Location, "hash" | "pathname" | "search"> = window.location,
  history: Pick<History, "replaceState" | "state"> = window.history,
): boolean {
  const legacy = clean(readStorage(KEY));
  if (legacy !== null) {
    if (tokenStore.get() === null) tokenStore.set(legacy);
    writeStorage(KEY, null);
  }
  const token = tokenFromFragment(location.hash);
  if (token === null) return false;
  tokenStore.set(token);
  try {
    history.replaceState(history.state, "", `${location.pathname}${location.search}${fragmentWithoutToken(location.hash)}`);
  } catch {
    /* sandboxed or opaque origins: nothing to strip */
  }
  return true;
}

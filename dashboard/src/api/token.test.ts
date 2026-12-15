import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { adoptTokenFromLocation, tokenFromFragment, tokenFromInput, tokenStore } from "./token";

const KEY = "chaos-kitten.token";

function fakeLocation(hash: string, pathname = "/scans/abc", search = "") {
  return { hash, pathname, search };
}

function fakeHistory() {
  const replaceState = vi.fn<(state: unknown, unused: string, url?: string | URL | null) => void>();
  return { replaceState, state: { idx: 3 } };
}

beforeEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
});

afterEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
});

describe("tokenStore", () => {
  it("keeps the token in sessionStorage (this tab only), never localStorage", () => {
    const seen: (string | null)[] = [];
    const unsubscribe = tokenStore.subscribe((t) => seen.push(t));
    tokenStore.set("  purr-secret  ");
    expect(tokenStore.get()).toBe("purr-secret");
    expect(window.sessionStorage.getItem(KEY)).toBe("purr-secret");
    expect(window.localStorage.getItem(KEY)).toBeNull();
    tokenStore.set("   ");
    expect(tokenStore.get()).toBeNull();
    expect(window.sessionStorage.getItem(KEY)).toBeNull();
    unsubscribe();
    tokenStore.set("ignored-by-listener");
    expect(seen).toEqual(["purr-secret", null]);
  });
});

describe("tokenFromFragment", () => {
  it("reads #token= and ignores hash-router paths", () => {
    expect(tokenFromFragment("#token=abc_DEF-123")).toBe("abc_DEF-123");
    expect(tokenFromFragment("token=abc")).toBe("abc");
    expect(tokenFromFragment("#view=1&token=a%2Bb")).toBe("a+b");
    expect(tokenFromFragment("#/scans?token=abc")).toBeNull();
    expect(tokenFromFragment("#token=")).toBeNull();
    expect(tokenFromFragment("")).toBeNull();
    expect(tokenFromFragment("#section-2")).toBeNull();
  });
});

describe("tokenFromInput", () => {
  it("accepts a bare token or the whole dashboard link", () => {
    expect(tokenFromInput("  s3cret  ")).toBe("s3cret");
    expect(tokenFromInput("http://127.0.0.1:8484/#token=s3cret")).toBe("s3cret");
    expect(tokenFromInput("https://kitten.internal/scans/x#token=abc%3D")).toBe("abc=");
    expect(tokenFromInput("#token=xyz")).toBe("xyz");
    expect(tokenFromInput("http://127.0.0.1:8484/")).toBeNull();
    expect(tokenFromInput("")).toBeNull();
  });
});

describe("adoptTokenFromLocation", () => {
  it("adopts a #token= fragment and strips it from the address bar", () => {
    const history = fakeHistory();
    expect(adoptTokenFromLocation(fakeLocation("#token=from-link", "/scans/abc", "?tab=findings"), history)).toBe(true);
    expect(tokenStore.get()).toBe("from-link");
    expect(history.replaceState).toHaveBeenCalledTimes(1);
    const [state, , url] = history.replaceState.mock.calls[0] ?? [];
    expect(state).toEqual({ idx: 3 });
    expect(url).toBe("/scans/abc?tab=findings");
    expect(String(url)).not.toContain("from-link");
  });

  it("keeps other fragment parameters", () => {
    const history = fakeHistory();
    adoptTokenFromLocation(fakeLocation("#a=1&token=t&b=2", "/"), history);
    expect(history.replaceState.mock.calls[0]?.[2]).toBe("/#a=1&b=2");
  });

  it("replaces an older token with the one in the link", () => {
    tokenStore.set("old");
    adoptTokenFromLocation(fakeLocation("#token=new"), fakeHistory());
    expect(tokenStore.get()).toBe("new");
  });

  it("does nothing without a fragment token", () => {
    const history = fakeHistory();
    expect(adoptTokenFromLocation(fakeLocation(""), history)).toBe(false);
    expect(adoptTokenFromLocation(fakeLocation("#/scans"), history)).toBe(false);
    expect(history.replaceState).not.toHaveBeenCalled();
    expect(tokenStore.get()).toBeNull();
  });

  it("moves a token saved by older dashboards out of localStorage", () => {
    window.localStorage.setItem(KEY, "legacy-token");
    expect(adoptTokenFromLocation(fakeLocation(""), fakeHistory())).toBe(false);
    expect(tokenStore.get()).toBe("legacy-token");
    expect(window.localStorage.getItem(KEY)).toBeNull();
  });

  it("survives a history object that refuses replaceState", () => {
    const history = {
      state: null,
      replaceState: () => {
        throw new DOMException("denied", "SecurityError");
      },
    };
    expect(adoptTokenFromLocation(fakeLocation("#token=still-adopted"), history)).toBe(true);
    expect(tokenStore.get()).toBe("still-adopted");
  });
});

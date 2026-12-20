import { describe, expect, it } from "vitest";

import { hostOf, maskUrlCredentials } from "./format";
import { scanTitle } from "./scans";

// Placeholder credentials, not real secrets.
describe("maskUrlCredentials", () => {
  it.each([
    ["http://alice:PLACEHOLDER-PASS@api.test/v1", "http://alice:***@api.test/v1"],
    ["https://PLACEHOLDER-TOKEN@api.test", "https://***@api.test"],
    ["http://alice:p@ss@api.test/x?y=1", "http://alice:***@api.test/x?y=1"],
    ["mcp:http://a:PLACEHOLDER-B@x.test/mcp,https://c:PLACEHOLDER-D@y.test/mcp", "mcp:http://a:***@x.test/mcp,https://c:***@y.test/mcp"],
    // A key as the Basic username, with an empty, placeholder or short password.
    ["https://sk_test_PLACEHOLDER:@api.test/openapi.json", "https://***@api.test/openapi.json"],
    ["https://PLACEHOLDER-KEY:X@api.test", "https://***@api.test"],
    ["http://a:b@x.test/mcp", "http://***@x.test/mcp"],
    ["http://alice:%41%42%43@api.test", "http://***@api.test"],
    ["http://:PLACEHOLDER-PASS@api.test", "http://***@api.test"],
    ["http://api.test/users/@me", "http://api.test/users/@me"],
    ["http://api.test/?next=a@b", "http://api.test/?next=a@b"],
    ["mailto:alice@example.com", "mailto:alice@example.com"],
  ])("%s", (text, masked) => {
    expect(maskUrlCredentials(text)).toBe(masked);
    expect(maskUrlCredentials(masked)).toBe(masked);
  });

  it("passes empty values through", () => {
    expect(maskUrlCredentials(null)).toBeNull();
    expect(maskUrlCredentials(undefined)).toBeUndefined();
    expect(maskUrlCredentials("")).toBe("");
  });

  it("never shows credentials in a host or a scan title", () => {
    expect(hostOf("http://alice:PLACEHOLDER-PASS@api.test:8080/v1")).toBe("api.test:8080");
    expect(hostOf("not a url http://alice:PLACEHOLDER-PASS@")).not.toContain("PLACEHOLDER-PASS");
    expect(scanTitle({ name: null, api_title: null, target: "http://alice:PLACEHOLDER-PASS@api.test" })).toBe("api.test");
  });
});

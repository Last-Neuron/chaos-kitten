import { describe, expect, it } from "vitest";

import { categoryLabel } from "./severity";
import { cweRef, owaspRef } from "./taxonomy";

describe("taxonomy", () => {
  it("links OWASP LLM Top 10 (2025) ids to their risk pages", () => {
    expect(owaspRef("LLM01:2025 Prompt Injection")).toEqual({
      label: "LLM01:2025",
      name: "Prompt Injection",
      url: "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
      title: "OWASP Top 10 for LLM Applications (2025): Prompt Injection",
      family: "llm",
    });
    expect(owaspRef("llm7:2025").url).toBe("https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/");
    expect(owaspRef("LLM06:2025 Excessive Agency").name).toBe("Excessive Agency");
    expect(owaspRef("LLM10:2025").label).toBe("LLM10:2025");
  });

  it("links API Top 10 (2023) and Top 10 (2021) ids to the exact risk", () => {
    expect(owaspRef("API8:2023 Security Misconfiguration").url).toBe("https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/");
    expect(owaspRef("API10:2023").url).toBe("https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/");
    expect(owaspRef("A03:2021 Injection")).toMatchObject({ label: "A03:2021", url: "https://owasp.org/Top10/A03_2021-Injection/", family: "web" });
  });

  it("leaves unknown ids (custom profiles) as plain text", () => {
    expect(owaspRef("LLM11:2025")).toMatchObject({ label: "LLM11:2025", url: null });
    expect(owaspRef("LLM01:2023")).toMatchObject({ url: null });
    expect(owaspRef("javascript:alert(1)")).toMatchObject({ url: null });
    expect(cweRef("CWE-1427")).toMatchObject({ label: "CWE-1427", url: "https://cwe.mitre.org/data/definitions/1427.html" });
    expect(cweRef("cwe 89").label).toBe("CWE-89");
    expect(cweRef("NVD-CWE-Other")).toMatchObject({ url: null });
  });

  it("labels the agentic finding categories", () => {
    expect(categoryLabel("mcp")).toBe("MCP");
    expect(categoryLabel("llm")).toBe("LLM");
    expect(categoryLabel("file-handling")).toBe("File handling");
    expect(categoryLabel("custom_thing")).toBe("Custom thing");
  });
});

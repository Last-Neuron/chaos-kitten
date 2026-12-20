import type { Metadata } from "next";

import { PageHeader, ProseContainer } from "@/components/page-header";
import { pageMetadata } from "@/lib/metadata";
import { LINKS } from "@/lib/site";

export const metadata: Metadata = pageMetadata({
  title: "Privacy",
  description: "What this website and the Chaos Kitten scanner do, and do not do, with your data.",
  path: "/privacy/",
});

export default function PrivacyPage() {
  return (
    <>
      <PageHeader eyebrow="Privacy" title="Privacy notice" lede="Short version: the website has no analytics or cookies, and the scanner runs on your machine." />
      <ProseContainer>
        <p className="text-sm text-muted">Last updated: December 2026</p>

        <h2 id="website">This website</h2>
        <ul>
          <li>
            The site is a set of static files hosted on{" "}
            <a href="https://vercel.com/legal/privacy-policy" rel="noopener noreferrer">
              Vercel
            </a>
            . Like any web host, Vercel processes request data (such as IP address, user agent and the page requested) to
            deliver and protect the site.
          </li>
          <li>We use no analytics, no tracking pixels, no cookies and no forms.</li>
          <li>
            Your light/dark theme choice is saved in your browser&apos;s local storage and never leaves your device.
          </li>
          <li>
            Contributor avatars on the home page are images served by GitHub (avatars.githubusercontent.com), so your browser
            requests them from GitHub. No other third-party resources are loaded.
          </li>
          <li>
            The <a href="/demo/">live demo</a> runs entirely in your browser on built-in sample data; nothing you do
            there is sent anywhere.
          </li>
        </ul>

        <h2 id="scanner">The Chaos Kitten scanner</h2>
        <ul>
          <li>
            The CLI, the local dashboard, the MCP server for coding agents and the GitHub Action run on infrastructure you
            control. Scan results, reports and audit logs are written to your disk.
          </li>
          <li>The scanner does not send usage data or scan results to the Chaos Kitten project.</li>
          <li>It only sends requests to the target and the hosts you allow in its scope configuration.</li>
          <li>
            The optional AI assistant needs the <code>ai</code> extra. With it installed, it turns on when an Anthropic or
            OpenAI key is in the environment or a local Ollama model is configured; <code>--no-llm</code> or{" "}
            <code>provider: none</code> keeps it off. When a hosted provider is used, endpoint descriptions and redacted
            excerpts are sent to it under its own terms, within the call budget you set. Credentials and key-shaped strings
            are redacted first, but response excerpts can contain business data. With Ollama, the model runs locally. Scans
            started by coding agents through <code>chaos-kitten mcp</code> never use the assistant.
          </li>
        </ul>

        <h2 id="github">GitHub</h2>
        <p>
          Issues, discussions and pull requests happen on GitHub and are covered by{" "}
          <a href="https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement" rel="noopener noreferrer">
            GitHub&apos;s privacy statement
          </a>
          .
        </p>

        <h2 id="contact">Questions</h2>
        <p>
          Ask in{" "}
          <a href={LINKS.discussions} rel="noopener noreferrer">
            GitHub Discussions
          </a>
          . Changes to this notice are tracked in the repository&apos;s history.
        </p>
      </ProseContainer>
    </>
  );
}

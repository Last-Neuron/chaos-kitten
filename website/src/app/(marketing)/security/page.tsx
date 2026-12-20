import { ArrowUpRight, ShieldAlert } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { ExternalButton } from "@/components/button";
import { PageHeader, ProseContainer } from "@/components/page-header";
import { pageMetadata } from "@/lib/metadata";
import { LINKS } from "@/lib/site";

export const metadata: Metadata = pageMetadata({
  title: "Security",
  description: "Responsible use of Chaos Kitten and how to report a vulnerability in the scanner, the dashboard, the GitHub Action or this website.",
  path: "/security/",
});

export default function SecurityPage() {
  return (
    <>
      <PageHeader
        eyebrow="Security"
        title="Responsible use and vulnerability reporting"
        lede="Chaos Kitten sends attack traffic on your behalf. Use it only where you are allowed to, and tell us privately if you find a hole in it."
      >
        <div className="mt-8 flex flex-wrap gap-3">
          <ExternalButton href={LINKS.reportVulnerability}>
            <ShieldAlert className="size-4" aria-hidden="true" /> Report a vulnerability
          </ExternalButton>
          <ExternalButton href={LINKS.securityFile} variant="secondary">
            Read SECURITY.md <ArrowUpRight className="size-4" aria-hidden="true" />
          </ExternalButton>
        </div>
      </PageHeader>
      <ProseContainer>
        <h2 id="responsible-use">Responsible use</h2>
        <ul>
          <li>
            <strong>Only scan systems you own or have explicit, written permission to test.</strong> Unauthorized scanning
            can be illegal and can disrupt services.
          </li>
          <li>
            Prefer staging or a dedicated test environment. The defaults help (scope lock, non-destructive mode, a request
            budget and rate limiting), but they are not a substitute for permission.
          </li>
          <li>
            Loosening a guard (for example <code>--allow-destructive</code> or extra <code>allowed_domains</code>) is always
            explicit. Read what it does first.
          </li>
          <li>
            Scanning an MCP server calls its tools. In the default mode only tools annotated read-only are called, but a tool
            that misreports its annotations can still change data.
          </li>
          <li>
            When a coding agent runs scans through <code>chaos-kitten mcp</code>, you decide which hosts it may scan with{" "}
            <code>--allow-target</code>; by default only loopback and private networks.
          </li>
          <li>
            The bundled Vulnerable Kitten Lab is <strong>intentionally vulnerable</strong>. It binds to 127.0.0.1; never expose
            it on a network.
          </li>
          <li>
            Treat reports as sensitive: they contain request and response evidence from your API. Credentials are
            redacted, but payloads and response excerpts are kept, so review a report before sharing it.
          </li>
        </ul>

        <h2 id="reporting">Reporting a vulnerability</h2>
        <p>
          Please report security issues in Chaos Kitten privately through{" "}
          <a href={LINKS.reportVulnerability} rel="noopener noreferrer">
            GitHub private vulnerability reporting
          </a>
          , not in public issues or discussions. Include the version (<code>chaos-kitten version</code>), what you did, what
          happened and, if possible, a minimal reproduction.
        </p>
        <p>
          In scope: the CLI and Python package, the local server and dashboard, generated reports, the MCP server for
          coding agents (<code>chaos-kitten mcp</code>), the GitHub Action and the container image. Out of scope: the
          intentionally vulnerable demo lab, and vulnerabilities that Chaos Kitten finds in other people&apos;s APIs: report
          those to the API&apos;s owner.
        </p>
        <p>
          Supported versions, response targets and the full policy are in{" "}
          <a href={LINKS.securityFile} rel="noopener noreferrer">
            SECURITY.md
          </a>
          .
        </p>

        <h2 id="false-positives">False positives</h2>
        <p>
          A finding you believe is wrong is not a security issue. Please open a regular{" "}
          <a href={LINKS.newIssue} rel="noopener noreferrer">
            issue
          </a>{" "}
          with the rule ID and a redacted excerpt of the evidence. False-positive reports directly improve the detectors.
        </p>

        <h2 id="this-site">This website</h2>
        <p>
          This site is a static export with no server-side code. It sends a restrictive Content-Security-Policy, loads no
          third-party scripts, styles or fonts, and sets no cookies. See the <Link href="/privacy/">privacy notice</Link> for
          what is logged. If you find a problem with the site itself, the same private reporting channel works.
        </p>
      </ProseContainer>
    </>
  );
}

import type { Metadata } from "next";
import Link from "next/link";

import { PageHeader, ProseContainer } from "@/components/page-header";
import { pageMetadata } from "@/lib/metadata";
import { LINKS } from "@/lib/site";

export const metadata: Metadata = pageMetadata({
  title: "Terms",
  description: "Chaos Kitten is MIT-licensed software. Acceptable use: authorized security testing only.",
  path: "/terms/",
});

export default function TermsPage() {
  return (
    <>
      <PageHeader eyebrow="Terms" title="Terms of use" lede="Chaos Kitten is free, open-source software. The one rule: only test what you are authorized to test." />
      <ProseContainer>
        <p className="text-sm text-muted">Last updated: December 2026</p>

        <h2 id="license">License</h2>
        <p>
          Chaos Kitten is released under the{" "}
          <a href={LINKS.license} rel="noopener noreferrer">
            MIT License
          </a>
          . You may use, copy, modify and distribute it under that license. As the license states, the software is provided
          &ldquo;as is&rdquo;, without warranty of any kind.
        </p>

        <h2 id="acceptable-use">Acceptable use</h2>
        <ul>
          <li>Use Chaos Kitten only against systems you own or have explicit, written permission to test.</li>
          <li>
            You are responsible for complying with applicable laws and with the terms of the systems and providers you use,
            including any AI provider you enable.
          </li>
          <li>Do not use it to attack, disrupt or gain unauthorized access to third-party systems.</li>
          <li>Run the intentionally vulnerable demo lab locally only.</li>
        </ul>
        <p>
          See <Link href="/security/">Security</Link> for responsible-use guidance and how to report a vulnerability in Chaos
          Kitten itself.
        </p>

        <h2 id="website">This website</h2>
        <p>
          The site and its documentation are generated from the{" "}
          <a href={LINKS.repo} rel="noopener noreferrer">
            Chaos Kitten repository
          </a>{" "}
          and provided for information, without warranty. Third-party services linked from it (GitHub, Vercel, AI providers)
          have their own terms. See the <Link href="/privacy/">privacy notice</Link> for what is logged.
        </p>
      </ProseContainer>
    </>
  );
}

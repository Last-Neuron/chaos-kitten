import type { Metadata } from "next";

import { Ai } from "@/components/home/ai";
import { Ci } from "@/components/home/ci";
import { CompareTeaser } from "@/components/home/compare-teaser";
import { Contributors } from "@/components/home/contributors";
import { Dashboard } from "@/components/home/dashboard";
import { Features } from "@/components/home/features";
import { FinalCta } from "@/components/home/final-cta";
import { Hero } from "@/components/home/hero";
import { HowItWorks } from "@/components/home/how-it-works";
import { Safety } from "@/components/home/safety";
import { pageMetadata } from "@/lib/metadata";
import { LINKS, REPO_URL, SHORT_DESCRIPTION, SITE_NAME, SITE_URL, TAGLINE, VERSION } from "@/lib/site";

export const metadata: Metadata = pageMetadata({
  title: `${SITE_NAME} — open-source API security scanner`,
  description: TAGLINE,
  path: "/",
  absoluteTitle: true,
});

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: SITE_NAME,
  description: SHORT_DESCRIPTION,
  url: SITE_URL,
  applicationCategory: "SecurityApplication",
  applicationSubCategory: "API security testing (DAST)",
  operatingSystem: "Linux, macOS, Windows",
  softwareVersion: VERSION,
  license: "https://opensource.org/licenses/MIT",
  isAccessibleForFree: true,
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  codeRepository: REPO_URL,
  downloadUrl: LINKS.releases,
  image: `${SITE_URL}/opengraph-image.png`,
  author: { "@type": "Organization", name: "Last Neuron", url: "https://github.com/Last-Neuron" },
};

export default function HomePage() {
  return (
    <>
      <script
        type="application/ld+json"
        // JSON.stringify output with "<" escaped cannot break out of the script element.
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, "\\u003c") }}
      />
      <Hero />
      <Features />
      <HowItWorks />
      <Safety />
      <Ci />
      <Dashboard />
      <Ai />
      <CompareTeaser />
      <Contributors />
      <FinalCta />
    </>
  );
}

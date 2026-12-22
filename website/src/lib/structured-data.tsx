import { LINKS, ORG_URL, REPO_URL, SHORT_DESCRIPTION, SITE_NAME, SITE_URL, VERSION } from "./site";

/** schema.org nodes for the pages. State only what the page itself shows. */
export type JsonLdNode = Record<string, unknown>;

const ORG_ID = `${SITE_URL}/#organization`;
const SITE_ID = `${SITE_URL}/#website`;
const APP_ID = `${SITE_URL}/#software`;

const absolute = (href: string) => `${SITE_URL}${href}`;

const ORGANIZATION: JsonLdNode = {
  "@type": "Organization",
  "@id": ORG_ID,
  name: "Last Neuron",
  url: ORG_URL,
  sameAs: [ORG_URL],
};

const WEBSITE: JsonLdNode = {
  "@type": "WebSite",
  "@id": SITE_ID,
  name: SITE_NAME,
  url: `${SITE_URL}/`,
  inLanguage: "en",
  publisher: { "@id": ORG_ID },
};

export const HOME_GRAPH: JsonLdNode[] = [
  ORGANIZATION,
  WEBSITE,
  {
    "@type": "SoftwareApplication",
    "@id": APP_ID,
    name: SITE_NAME,
    description: SHORT_DESCRIPTION,
    url: `${SITE_URL}/`,
    applicationCategory: "SecurityApplication",
    applicationSubCategory: "API, MCP server and LLM endpoint security testing (DAST)",
    operatingSystem: "Linux, macOS, Windows",
    softwareVersion: VERSION,
    license: LINKS.license,
    isAccessibleForFree: true,
    offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
    image: absolute("/opengraph-image.png"),
    author: { "@id": ORG_ID },
  },
  {
    "@type": "SoftwareSourceCode",
    name: SITE_NAME,
    codeRepository: REPO_URL,
    programmingLanguage: "Python",
    license: LINKS.license,
    targetProduct: { "@id": APP_ID },
  },
];

export function breadcrumbs(trail: ReadonlyArray<{ name: string; href?: string }>): JsonLdNode {
  return {
    "@type": "BreadcrumbList",
    itemListElement: trail.map((item, index) => ({
      "@type": "ListItem",
      position: index + 1,
      name: item.name,
      ...(item.href ? { item: absolute(item.href) } : {}),
    })),
  };
}

export function techArticle(input: { headline: string; description: string; href: string; image?: string; updated?: string }): JsonLdNode {
  return {
    "@type": "TechArticle",
    headline: input.headline,
    description: input.description,
    mainEntityOfPage: absolute(input.href),
    image: absolute(input.image ?? "/opengraph-image.png"),
    inLanguage: "en",
    ...(input.updated ? { dateModified: input.updated } : {}),
    author: ORGANIZATION,
    publisher: ORGANIZATION,
    isPartOf: WEBSITE,
  };
}

export function JsonLd({ graph }: { graph: readonly JsonLdNode[] }) {
  return (
    <script
      type="application/ld+json"
      // JSON.stringify output with "<" escaped cannot break out of the script element.
      dangerouslySetInnerHTML={{ __html: JSON.stringify({ "@context": "https://schema.org", "@graph": graph }).replace(/</g, "\\u003c") }}
    />
  );
}

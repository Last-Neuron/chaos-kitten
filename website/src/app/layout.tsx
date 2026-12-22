import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";

import { OG_IMAGE } from "@/lib/metadata";
import { HOME_TITLE, SHORT_DESCRIPTION, SITE_NAME, SITE_URL } from "@/lib/site";

import "./globals.css";

// Self-hosted variable fonts (no requests to third-party font CDNs).
const urbanist = localFont({
  src: "../../node_modules/@fontsource-variable/urbanist/files/urbanist-latin-wght-normal.woff2",
  variable: "--font-urbanist",
  weight: "100 900",
  display: "swap",
});

const jetbrains = localFont({
  src: "../../node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2",
  variable: "--font-jetbrains",
  weight: "100 800",
  display: "swap",
  preload: false,
});

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: HOME_TITLE,
    template: `%s · ${SITE_NAME}`,
  },
  description: SHORT_DESCRIPTION,
  applicationName: SITE_NAME,
  keywords: [
    "API security",
    "DAST",
    "OpenAPI",
    "GraphQL",
    "security scanner",
    "OWASP API Security Top 10",
    "BOLA",
    "MCP security",
    "MCP server scanner",
    "prompt injection",
    "OWASP Top 10 for LLM Applications",
    "coding agents",
    "SARIF",
    "GitHub Actions",
    "open source",
  ],
  authors: [{ name: "Chaos Kitten contributors", url: "https://github.com/Last-Neuron/chaos-kitten/graphs/contributors" }],
  creator: "Last Neuron",
  alternates: { canonical: "/" },
  openGraph: {
    type: "website",
    siteName: SITE_NAME,
    locale: "en_US",
    url: "/",
    title: HOME_TITLE,
    description: SHORT_DESCRIPTION,
    images: [OG_IMAGE],
  },
  twitter: {
    card: "summary_large_image",
    title: HOME_TITLE,
    description: SHORT_DESCRIPTION,
    images: [OG_IMAGE],
  },
  robots: { index: true, follow: true },
  formatDetection: { telephone: false, email: false, address: false },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#10141d" },
    { media: "(prefers-color-scheme: light)", color: "#e9edf3" },
  ],
  colorScheme: "dark light",
};

// Applies the persisted theme before first paint (the device's setting until one is chosen). Uses the same
// storage key as the dashboard so /demo/ and the site agree.
const themeScript = `(function(){try{var t=localStorage.getItem("chaos-kitten.theme");var d=t?t!=="light":!matchMedia("(prefers-color-scheme: light)").matches;var r=document.documentElement;r.classList.toggle("dark",d);r.style.colorScheme=d?"dark":"light";}catch(e){}})();`;

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`dark ${urbanist.variable} ${jetbrains.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body>{children}</body>
    </html>
  );
}

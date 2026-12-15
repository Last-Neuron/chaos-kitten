import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";

import { OG_IMAGE } from "@/lib/metadata";
import { SHORT_DESCRIPTION, SITE_NAME, SITE_URL } from "@/lib/site";

import "./globals.css";

// Self-hosted variable fonts (no requests to third-party font CDNs).
const inter = localFont({
  src: "../../node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2",
  variable: "--font-inter",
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
    default: `${SITE_NAME} — open-source API security scanner`,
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
    title: `${SITE_NAME} — open-source API security scanner`,
    description: SHORT_DESCRIPTION,
    images: [OG_IMAGE],
  },
  twitter: {
    card: "summary_large_image",
    title: `${SITE_NAME} — open-source API security scanner`,
    description: SHORT_DESCRIPTION,
    images: [OG_IMAGE],
  },
  robots: { index: true, follow: true },
  formatDetection: { telephone: false, email: false, address: false },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#0c0a12" },
    { media: "(prefers-color-scheme: light)", color: "#f7f6fb" },
  ],
  colorScheme: "dark light",
};

// Applies the persisted theme before first paint (dark-first). Uses the same
// storage key as the dashboard so /demo/ and the site agree.
const themeScript = `(function(){try{var t=localStorage.getItem("chaos-kitten.theme");var d=t!=="light";var r=document.documentElement;r.classList.toggle("dark",d);r.style.colorScheme=d?"dark":"light";}catch(e){}})();`;

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`dark ${inter.variable} ${jetbrains.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body>{children}</body>
    </html>
  );
}

import type { Metadata } from "next";

import { AgentSurface } from "@/components/home/agent-surface";
import { Ai } from "@/components/home/ai";
import { Ci } from "@/components/home/ci";
import { CodingAgents } from "@/components/home/coding-agents";
import { CompareTeaser } from "@/components/home/compare-teaser";
import { Contributors } from "@/components/home/contributors";
import { Dashboard } from "@/components/home/dashboard";
import { Features } from "@/components/home/features";
import { FinalCta } from "@/components/home/final-cta";
import { Guides } from "@/components/home/guides";
import { Hero } from "@/components/home/hero";
import { HowItWorks } from "@/components/home/how-it-works";
import { Safety } from "@/components/home/safety";
import { pageMetadata } from "@/lib/metadata";
import { HOME_TITLE, SHORT_DESCRIPTION } from "@/lib/site";
import { HOME_GRAPH, JsonLd } from "@/lib/structured-data";

export const metadata: Metadata = pageMetadata({
  title: HOME_TITLE,
  description: SHORT_DESCRIPTION,
  path: "/",
  absoluteTitle: true,
});

export default function HomePage() {
  return (
    <>
      <JsonLd graph={HOME_GRAPH} />
      <Hero />
      <Features />
      <HowItWorks />
      <Ci />
      <CodingAgents />
      <AgentSurface />
      <Safety />
      <Dashboard />
      <Ai />
      <Guides />
      <CompareTeaser />
      <Contributors />
      <FinalCta />
    </>
  );
}

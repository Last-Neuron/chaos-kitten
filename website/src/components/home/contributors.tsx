import { ArrowUpRight, HeartHandshake } from "lucide-react";
import Image from "next/image";

import { getContributors } from "@/lib/github";
import { LINKS } from "@/lib/site";

import { ExternalButton } from "../button";
import { GitHubIcon } from "../icons";
import { Section } from "../section";

/** Contributor avatars fetched at build time; falls back to links when offline. */
export async function Contributors() {
  const contributors = await getContributors();
  return (
    <Section
      id="contributors"
      eyebrow="Community"
      title="Built in the open"
      lede="Chaos Kitten is MIT-licensed and built by its contributors. New attack profiles, docs fixes and false-positive reports are all welcome."
      className="border-y border-line bg-surface/40"
    >
      {contributors && contributors.length > 0 ? (
        <ul className="mt-12 flex flex-wrap gap-3" aria-label={`${contributors.length} contributors`}>
          {contributors.map((person) => (
            <li key={person.login}>
              <a
                href={person.profileUrl}
                rel="noopener noreferrer"
                title={person.login}
                className="block rounded-full ring-2 ring-transparent transition hover:ring-brand"
              >
                <Image
                  src={person.avatarUrl}
                  alt={person.login}
                  width={48}
                  height={48}
                  loading="lazy"
                  className="size-12 rounded-full border border-line bg-surface-2"
                />
              </a>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-12 flex items-center gap-2 text-muted">
          <HeartHandshake className="size-5 text-brand-strong" aria-hidden="true" />
          See everyone who has contributed on{" "}
          <a href={LINKS.contributors} rel="noopener noreferrer" className="font-medium text-brand-strong underline underline-offset-4">
            GitHub
          </a>
          .
        </p>
      )}
      <div className="mt-10 flex flex-wrap gap-3">
        <ExternalButton href={LINKS.contributing} variant="secondary">
          <GitHubIcon className="size-4" /> Contributing guide
        </ExternalButton>
        <ExternalButton href={LINKS.goodFirstIssues} variant="ghost">
          Good first issues <ArrowUpRight className="size-4" aria-hidden="true" />
        </ExternalButton>
      </div>
    </Section>
  );
}

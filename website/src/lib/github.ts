import { REPO_SLUG } from "./site";

export type Contributor = {
  login: string;
  avatarUrl: string;
  profileUrl: string;
  contributions: number;
};

type ApiContributor = {
  login?: unknown;
  avatar_url?: unknown;
  html_url?: unknown;
  contributions?: unknown;
  type?: unknown;
};

/**
 * Fetches the repository's contributors once, at build time (static export:
 * no client-side GitHub API calls). Returns null when offline, rate-limited
 * or disabled (CHAOS_KITTEN_OFFLINE=1) so the page can render a fallback.
 * Set GITHUB_TOKEN in the build environment to avoid the anonymous rate limit.
 */
export async function getContributors(): Promise<Contributor[] | null> {
  if (process.env.CHAOS_KITTEN_OFFLINE === "1") return null;
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "chaos-kitten-website-build",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  try {
    const response = await fetch(`https://api.github.com/repos/${REPO_SLUG}/contributors?per_page=100`, {
      headers,
      signal: AbortSignal.timeout(8000),
      cache: "force-cache",
    });
    if (!response.ok) return null;
    const data: unknown = await response.json();
    if (!Array.isArray(data)) return null;
    return (data as ApiContributor[])
      .filter(
        (item) =>
          typeof item.login === "string" &&
          typeof item.avatar_url === "string" &&
          item.avatar_url.startsWith("https://avatars.githubusercontent.com/") &&
          item.type !== "Bot" &&
          !item.login.endsWith("[bot]"),
      )
      .map((item) => {
        const avatar = new URL(String(item.avatar_url));
        avatar.searchParams.set("s", "96");
        return {
          login: String(item.login),
          avatarUrl: avatar.toString(),
          profileUrl: `https://github.com/${encodeURIComponent(String(item.login))}`,
          contributions: typeof item.contributions === "number" ? item.contributions : 0,
        };
      });
  } catch {
    return null;
  }
}

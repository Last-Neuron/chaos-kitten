const NUMBER = new Intl.NumberFormat("en-US");

export function formatNumber(value: number | null | undefined): string {
  return value === null || value === undefined || Number.isNaN(value) ? "—" : NUMBER.format(value);
}

/** 94.3 → "1m 34s", 4.2 → "4.2s", 3725 → "1h 2m". */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 10) return `${(Math.round(seconds * 10) / 10).toString()}s`;
  const total = Math.round(seconds);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${s}s`;
}

const RTF = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

/** "2 hours ago", "just now", "in 5 minutes". */
export function formatRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "—";
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "—";
  const diff = (then - now) / 1000;
  const abs = Math.abs(diff);
  if (abs < 45) return "just now";
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["minute", 60],
    ["hour", 3600],
    ["day", 86400],
    ["week", 604800],
    ["month", 2629800],
    ["year", 31557600],
  ];
  let chosen: [Intl.RelativeTimeFormatUnit, number] = ["minute", 60];
  for (const unit of units) {
    if (abs >= unit[1]) chosen = unit;
  }
  return RTF.format(Math.round(diff / chosen[1]), chosen[0]);
}

const DATE_TIME = new Intl.DateTimeFormat("en-US", {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? "—" : DATE_TIME.format(t);
}

const TIME = new Intl.DateTimeFormat("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? "—" : TIME.format(t);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** Seconds between two ISO timestamps (or until `now` when `end` is null). */
export function elapsedSeconds(start: string, end: string | null, now: number = Date.now()): number {
  const s = Date.parse(start);
  const e = end ? Date.parse(end) : now;
  return Number.isNaN(s) || Number.isNaN(e) ? 0 : Math.max(0, (e - s) / 1000);
}

/**
 * `scheme://userinfo@` anywhere in a text; the userinfo runs to the last `@`
 * of the authority. Mirrors `chaos_kitten/url_credentials.py`.
 */
const URL_USERINFO = /([A-Za-z][A-Za-z0-9+.-]{0,30}:\/\/)([^/?#\s@]*(?:@[^/?#\s@]*)*)@/g;

/**
 * A shorter password is a placeholder (`https://KEY:@host`, `KEY:X`): the
 * username is then the secret. Mirrors `MIN_PASSWORD_LENGTH` on the server.
 */
const MIN_PASSWORD_LENGTH = 4;

function decodeComponent(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/**
 * Mask the credentials of every URL in `text`: `http://alice:s3cret@api.test` →
 * `http://alice:***@api.test`. When the username is the secret (a key given
 * alone, `https://TOKEN@host`, or with an empty or placeholder password,
 * `https://TOKEN:@host`, `https://TOKEN:X@host`), the whole userinfo is
 * masked: `https://***@host`. The server already masks them; this keeps the
 * dashboard safe on its own.
 */
export function maskUrlCredentials(text: string): string;
export function maskUrlCredentials(text: string | null | undefined): string | null | undefined;
export function maskUrlCredentials(text: string | null | undefined): string | null | undefined {
  if (!text || !text.includes("@") || !text.includes("://")) return text;
  return text.replace(URL_USERINFO, (_match, scheme: string, userinfo: string) => {
    const colon = userinfo.indexOf(":");
    const user = colon >= 0 ? userinfo.slice(0, colon) : userinfo;
    const password = colon >= 0 ? userinfo.slice(colon + 1) : "";
    // `***`: masked before (masking stays idempotent).
    const showUser = user !== "" && (password === "***" || decodeComponent(password).length >= MIN_PASSWORD_LENGTH);
    return `${scheme}${showUser ? `${user}:***` : "***"}@`;
  });
}

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return maskUrlCredentials(url);
  }
}

export function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return `${formatNumber(count)} ${count === 1 ? singular : plural}`;
}

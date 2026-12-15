/** Web Storage helpers that never throw (privacy mode, disabled storage, sandboxed frames). */
type Area = "localStorage" | "sessionStorage";

function read(area: Area, key: string): string | null {
  try {
    return window[area].getItem(key);
  } catch {
    return null;
  }
}

function write(area: Area, key: string, value: string | null): void {
  try {
    if (value === null) window[area].removeItem(key);
    else window[area].setItem(key, value);
  } catch {
    /* ignore */
  }
}

/** localStorage: survives restarts (theme and other harmless preferences only). */
export function readStorage(key: string): string | null {
  return read("localStorage", key);
}

export function writeStorage(key: string, value: string | null): void {
  write("localStorage", key, value);
}

/** sessionStorage: this tab only, gone when it closes (used for the API token). */
export function readSession(key: string): string | null {
  return read("sessionStorage", key);
}

export function writeSession(key: string, value: string | null): void {
  write("sessionStorage", key, value);
}

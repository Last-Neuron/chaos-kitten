/**
 * Tiny external store that flips to `true` when any API call returns 401,
 * so the shell can prompt for the server's API token (`chaos-kitten serve --token`).
 */
type Listener = () => void;

let unauthorized = false;
let lastMessage: string | null = null;
const listeners = new Set<Listener>();

function notify(): void {
  for (const l of listeners) l();
}

export const authSignal = {
  isUnauthorized: (): boolean => unauthorized,
  message: (): string | null => lastMessage,
  trigger(message?: string): void {
    lastMessage = message ?? null;
    if (unauthorized) return;
    unauthorized = true;
    notify();
  },
  reset(): void {
    if (!unauthorized) return;
    unauthorized = false;
    notify();
  },
  subscribe(listener: Listener): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
};

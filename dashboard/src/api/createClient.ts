import { authSignal } from "./authSignal";
import { ApiClient } from "./client";
import { tokenStore } from "./token";

/**
 * Build the API client for this build: the real server (same origin; Vite
 * proxies `/api` in dev) or, with `VITE_MOCK=1`, the in-browser mock backend.
 * The mock is imported dynamically so production bundles never contain it.
 */
export async function createApiClient(): Promise<ApiClient> {
  const common = {
    getToken: () => tokenStore.get(),
    onUnauthorized: (error: { message: string }) => {
      authSignal.trigger(error.message);
    },
  };
  if (import.meta.env.VITE_MOCK === "1") {
    const { createMockApi } = await import("./mock/backend");
    // A little latency keeps loading states honest in the demo.
    const mock = createMockApi({ latencyMs: () => 90 + Math.round(Math.random() * 160) });
    return new ApiClient({ ...common, fetch: mock.fetch, eventSourceFactory: mock.eventSourceFactory });
  }
  return new ApiClient(common);
}

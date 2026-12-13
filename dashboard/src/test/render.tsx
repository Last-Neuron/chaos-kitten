import { QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";

import { authSignal } from "../api/authSignal";
import { ApiClient } from "../api/client";
import { ApiProvider } from "../api/context";
import { createMockApi, type MockBackendOptions } from "../api/mock/backend";
import { tokenStore } from "../api/token";
import { ToastProvider } from "../components/ui/Toast";
import { createQueryClient } from "../queryClient";
import { routes } from "../router";

/**
 * Render the real app (all routes, providers and the API client) against the
 * in-browser mock backend at `path`.
 */
export function renderApp(path: string, options: MockBackendOptions = {}) {
  const mock = createMockApi({ latencyMs: 0, ...options });
  const client = new ApiClient({
    fetch: mock.fetch,
    eventSourceFactory: mock.eventSourceFactory,
    getToken: () => tokenStore.get(),
    onUnauthorized: (error) => {
      authSignal.trigger(error.message);
    },
  });
  const queryClient = createQueryClient();
  queryClient.setDefaultOptions({ queries: { ...queryClient.getDefaultOptions().queries, retry: false } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  const utils = render(
    <ApiProvider client={client}>
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <RouterProvider router={router} />
        </ToastProvider>
      </QueryClientProvider>
    </ApiProvider>,
  );
  return { ...utils, mock, client, router, queryClient };
}

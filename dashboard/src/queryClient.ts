import { QueryClient } from "@tanstack/react-query";

import { ApiError } from "./api/errors";

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 10_000,
        // Retry only what can recover by itself (network blips, 5xx).
        retry: (count, error) =>
          error instanceof ApiError && (error.isNetwork || error.status >= 500) ? count < 2 : false,
      },
      mutations: { retry: false },
    },
  });
}

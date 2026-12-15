import { QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { RouterProvider } from "react-router/dom";

import type { ApiClient } from "./api/client";
import { ApiProvider } from "./api/context";
import { ToastProvider } from "./components/ui/Toast";
import { createQueryClient } from "./queryClient";
import { createAppRouter } from "./router";

export function App({ client }: { client: ApiClient }) {
  const [queryClient] = useState(createQueryClient);
  const [router] = useState(createAppRouter);
  return (
    <ApiProvider client={client}>
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <RouterProvider router={router} />
        </ToastProvider>
      </QueryClientProvider>
    </ApiProvider>
  );
}

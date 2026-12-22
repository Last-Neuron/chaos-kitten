import { RotateCcw } from "lucide-react";
import { isRouteErrorResponse, useRouteError } from "react-router";

import { Button } from "../ui/Button";
import { KittenScene } from "./Logo";

/** Last-resort error screen for render errors (the router's errorElement). */
export function RouteError() {
  const error = useRouteError();
  const message = isRouteErrorResponse(error)
    ? `${error.status} ${error.statusText}`
    : error instanceof Error
      ? error.message
      : "Unknown error";
  return (
    <main className="grid min-h-dvh place-items-center px-6">
      <div className="max-w-md text-center">
        <KittenScene scene="tipped" className="mx-auto mb-6" />
        <h1 className="text-title-1-semibold text-balance">The kitten knocked something over</h1>
        <p className="mt-2 text-body-regular text-muted">The dashboard hit an unexpected error. Reloading usually helps.</p>
        <pre className="mt-4 overflow-auto rounded-xl border border-line bg-code p-3 text-left font-mono text-caption-1-regular text-muted">
          {message}
        </pre>
        <Button
          className="mt-5"
          variant="primary"
          icon={<RotateCcw className="size-4" aria-hidden />}
          onClick={() => {
            window.location.reload();
          }}
        >
          Reload dashboard
        </Button>
      </div>
    </main>
  );
}

import { RotateCcw } from "lucide-react";
import { isRouteErrorResponse, useRouteError } from "react-router";

import { Button } from "../ui/Button";
import { LogoMark } from "./Logo";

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
        <LogoMark size={88} className="mx-auto mb-5" />
        <h1 className="text-xl font-semibold tracking-tight">The kitten knocked something over</h1>
        <p className="mt-2 text-sm text-muted">The dashboard hit an unexpected error. Reloading usually helps.</p>
        <pre className="mt-4 overflow-auto rounded-xl border border-line bg-code p-3 text-left font-mono text-xs text-muted">{message}</pre>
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

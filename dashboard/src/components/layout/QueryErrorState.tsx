import { KeyRound, PlugZap, RefreshCw, SearchX, TriangleAlert } from "lucide-react";

import { authSignal } from "../../api/authSignal";
import { ApiError, errorMessage } from "../../api/errors";
import { Button } from "../ui/Button";
import { EmptyState } from "../ui/EmptyState";

/** Friendly rendering of a failed query, with the right next step. */
export function QueryErrorState({
  error,
  onRetry,
  compact = false,
  notFoundTitle = "Not found",
}: {
  error: unknown;
  onRetry?: () => void;
  compact?: boolean;
  notFoundTitle?: string;
}) {
  const retry = onRetry ? (
    <Button variant="outline" icon={<RefreshCw className="size-4" aria-hidden />} onClick={onRetry}>
      Try again
    </Button>
  ) : null;

  if (error instanceof ApiError && error.isNetwork) {
    return (
      <EmptyState
        compact={compact}
        icon={<PlugZap className="size-6" aria-hidden />}
        title="Can’t reach the Chaos Kitten server"
        description={
          <>
            The dashboard talks to <code className="font-mono text-fg">chaos-kitten serve</code>. Make sure it is still running,
            then try again.
          </>
        }
        actions={retry}
      />
    );
  }
  if (error instanceof ApiError && error.isUnauthorized) {
    return (
      <EmptyState
        compact={compact}
        icon={<KeyRound className="size-6" aria-hidden />}
        title="This server needs an API token"
        description="Open the link chaos-kitten serve printed (…/#token=…), or enter the token to continue."
        actions={
          <Button
            variant="primary"
            onClick={() => {
              authSignal.trigger();
            }}
          >
            Enter token
          </Button>
        }
      />
    );
  }
  if (error instanceof ApiError && error.isNotFound) {
    return (
      <EmptyState
        compact={compact}
        icon={<SearchX className="size-6" aria-hidden />}
        title={notFoundTitle}
        description="The kitten looked under every couch cushion. It may have been deleted."
      />
    );
  }
  return (
    <EmptyState
      compact={compact}
      icon={<TriangleAlert className="size-6" aria-hidden />}
      title="Something went wrong"
      description={errorMessage(error)}
      actions={retry}
    />
  );
}

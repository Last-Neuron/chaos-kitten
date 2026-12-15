import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useReducer, useRef, useState } from "react";

import { useApi } from "../api/apiContext";
import { queryKeys } from "../api/queries";
import type { StreamStatus } from "../api/sse";
import { isTerminalStatus, type ScanEvent, type ScanResult } from "../api/types";
import { initialLiveState, liveReducer, type LiveState } from "../lib/progress";

type Action = { type: "reset" } | { type: "event"; event: ScanEvent };

function reducer(state: LiveState, action: Action): LiveState {
  return action.type === "reset" ? initialLiveState() : liveReducer(state, action.event);
}

/**
 * Subscribe to a scan's SSE stream. For finished scans the server replays
 * the full history and closes (powers the Activity tab); for running scans
 * it keeps streaming until `scan.finished`.
 */
export function useScanLive(scanId: string, enabled: boolean): LiveState & { connection: StreamStatus | "idle" } {
  const api = useApi();
  const qc = useQueryClient();
  const [state, dispatch] = useReducer(reducer, undefined, initialLiveState);
  const [connection, setConnection] = useState<StreamStatus | "idle">("idle");
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!enabled) return;
    dispatch({ type: "reset" });
    const refresh = (delay: number) => {
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      refreshTimer.current = setTimeout(() => {
        void qc.invalidateQueries({ queryKey: queryKeys.scan(scanId) });
        void qc.invalidateQueries({ queryKey: queryKeys.allScans });
      }, delay);
    };
    // Only refetch while our cached copy is still live; replayed history of
    // a finished scan must not trigger refetches.
    const cachedIsLive = () => {
      const cached = qc.getQueryData<ScanResult>(queryKeys.scan(scanId));
      return !cached || !isTerminalStatus(cached.status);
    };
    const stream = api.streamEvents(scanId, {
      onEvent: (event) => {
        dispatch({ type: "event", event });
        if (!cachedIsLive()) return;
        if (event.type === "scan.finished") refresh(150);
        else if (event.type === "phase.finished") refresh(400);
      },
      onStatus: setConnection,
    });
    return () => {
      stream.close();
      if (refreshTimer.current) clearTimeout(refreshTimer.current);
      setConnection("idle");
    };
  }, [api, qc, scanId, enabled]);

  return { ...state, connection };
}

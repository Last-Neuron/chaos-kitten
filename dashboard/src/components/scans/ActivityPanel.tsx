import { CircleAlert, CircleCheck, CircleX, Flag, Info, LoaderCircle, Signal, TriangleAlert, type LucideIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import type { StreamStatus } from "../../api/sse";
import type { ScanEvent } from "../../api/types";
import { cn } from "../../lib/cn";
import { describeEvent, filterActivity, type ActivityFilter, type ActivityKind } from "../../lib/events";
import { formatTime } from "../../lib/format";
import { SEVERITY_META } from "../../lib/severity";
import { EmptyState } from "../ui/EmptyState";
import { SegmentedControl } from "../ui/SegmentedControl";
import { Switch } from "../ui/Switch";

const KIND_ICONS: Record<ActivityKind, { icon: LucideIcon; className: string }> = {
  info: { icon: Info, className: "text-subtle" },
  debug: { icon: Info, className: "text-subtle" },
  warning: { icon: TriangleAlert, className: "text-warn" },
  error: { icon: CircleX, className: "text-danger" },
  finding: { icon: CircleAlert, className: "" },
  phase: { icon: Flag, className: "text-fg" },
  progress: { icon: Signal, className: "text-subtle" },
  success: { icon: CircleCheck, className: "text-ok" },
};

export function ActivityPanel({
  events,
  connection,
  live,
  onOpenFinding,
}: {
  events: readonly ScanEvent[];
  connection: StreamStatus | "idle";
  live: boolean;
  onOpenFinding: (id: string) => void;
}) {
  const [filter, setFilter] = useState<ActivityFilter>("all");
  const [showProgress, setShowProgress] = useState(false);
  const items = useMemo(() => filterActivity(events.map(describeEvent), filter, showProgress), [events, filter, showProgress]);
  const scroller = useRef<HTMLDivElement>(null);
  const stick = useRef(true);

  // Follow the tail while live, unless the user scrolled up.
  useEffect(() => {
    const el = scroller.current;
    if (el && live && stick.current) el.scrollTop = el.scrollHeight;
  }, [items.length, live]);

  return (
    <>
      <div className="flex flex-col gap-3 border-b border-line p-4 md:flex-row md:items-center">
        <SegmentedControl
          size="sm"
          label="Show"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "Everything" },
            { value: "findings", label: "Findings" },
            { value: "problems", label: "Warnings & errors" },
          ]}
        />
        <Switch checked={showProgress} onChange={setShowProgress} label="Progress ticks" />
        <div className="text-body-2-regular text-subtle md:ml-auto">
          {live ? (
            connection === "open" ? (
              <span className="inline-flex items-center gap-1.5 text-ok">
                <span className="size-1.5 rounded-full bg-ok" aria-hidden /> Streaming live
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5">
                <LoaderCircle className="size-3.5 motion-safe:animate-spin" aria-hidden /> {connection === "error" ? "Stream lost" : "Connecting…"}
              </span>
            )
          ) : (
            `${events.length} events recorded`
          )}
        </div>
      </div>
      {items.length === 0 ? (
        <EmptyState
          compact
          icon={<Signal className="size-6" aria-hidden />}
          title={events.length === 0 ? "Waiting for events" : "Nothing to show"}
          description={events.length === 0 ? "The event log streams in as soon as the scan reports progress." : "Try another filter."}
        />
      ) : (
        <div
          ref={scroller}
          onScroll={(e) => {
            const el = e.currentTarget;
            stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
          }}
          className="max-h-[36rem] overflow-y-auto"
          tabIndex={0}
          role="log"
          aria-live={live ? "polite" : "off"}
          aria-label="Scan activity"
        >
          <ol className="divide-y divide-line">
            {items.map((item) => {
              const meta = KIND_ICONS[item.kind];
              const Icon = meta.icon;
              const sev = item.severity ? SEVERITY_META[item.severity] : null;
              const findingId = item.findingId;
              return (
                <li key={item.seq} className="flex items-start gap-3 px-5 py-2.5 text-body-2-regular">
                  <time dateTime={item.ts} className="w-16 shrink-0 pt-px font-mono text-caption-1-regular text-subtle tabular-nums">
                    {formatTime(item.ts)}
                  </time>
                  <Icon className={cn("mt-0.5 size-4 shrink-0", meta.className)} style={sev ? { color: sev.color } : undefined} aria-hidden />
                  <div className="min-w-0 flex-1">
                    {sev ? <span className="mr-1.5 text-caption-1-regular font-semibold">{sev.label}</span> : null}
                    {findingId ? (
                      <button type="button" onClick={() => { onOpenFinding(findingId); }} className="text-left font-medium text-fg hover:underline">
                        {item.message}
                      </button>
                    ) : (
                      <span className={cn(item.kind === "progress" ? "text-muted" : "text-fg/90", item.kind === "phase" && "font-medium")}>{item.message}</span>
                    )}
                    {item.detail ? <span className="ml-2 font-mono text-caption-1-regular break-all text-subtle">{item.detail}</span> : null}
                  </div>
                </li>
              );
            })}
          </ol>
        </div>
      )}
    </>
  );
}

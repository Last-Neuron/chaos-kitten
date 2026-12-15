import { Lock, TriangleAlert } from "lucide-react";

import type { SpecPreview } from "../../api/types";
import { Badge } from "../ui/Badge";
import { MethodBadge } from "../ui/MethodBadge";

const FORMAT_LABELS: Record<string, string> = {
  "openapi-2.0": "Swagger 2.0",
  "openapi-3.0": "OpenAPI 3.0",
  "openapi-3.1": "OpenAPI 3.1",
  "postman-2.1": "Postman 2.1",
  graphql: "GraphQL",
};

export function SpecPreviewPanel({ preview }: { preview: SpecPreview }) {
  const secured = preview.endpoints.filter((e) => e.requires_auth).length;
  return (
    <div className="overflow-hidden rounded-xl border border-line">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-line bg-surface-2/60 px-4 py-3">
        <h3 className="text-sm font-semibold">
          {preview.title ?? "Untitled API"}
          {preview.version ? <span className="ml-1.5 font-normal text-subtle">v{preview.version}</span> : null}
        </h3>
        <Badge tone="brand">{FORMAT_LABELS[preview.spec_format] ?? preview.spec_format}</Badge>
        <span className="text-[13px] text-muted">
          {preview.endpoints.length} endpoint{preview.endpoints.length === 1 ? "" : "s"} · {secured} require auth
        </span>
        {preview.servers.length ? (
          <span className="truncate font-mono text-xs text-subtle sm:ml-auto">{preview.servers.join(", ")}</span>
        ) : null}
        {preview.source ? (
          <p className="w-full truncate text-xs text-subtle">
            Read from <span className="font-mono text-muted">{preview.source}</span>
          </p>
        ) : null}
      </div>
      {preview.warnings.length ? (
        <ul className="space-y-1 border-b border-line bg-warn/8 px-4 py-2.5 text-[13px] text-muted">
          {preview.warnings.map((w) => (
            <li key={w} className="flex items-start gap-2">
              <TriangleAlert className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden />
              {w}
            </li>
          ))}
        </ul>
      ) : null}
      <div className="max-h-80 overflow-auto">
        <table className="w-full text-left text-[13px]">
          <caption className="sr-only">Endpoints found in the spec</caption>
          <thead className="sticky top-0 bg-surface text-xs text-subtle">
            <tr className="border-b border-line">
              <th scope="col" className="py-2 pr-2 pl-4 font-medium">
                Endpoint
              </th>
              <th scope="col" className="hidden px-2 py-2 font-medium md:table-cell">
                Summary
              </th>
              <th scope="col" className="py-2 pr-4 pl-2 font-medium">
                Parameters
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {preview.endpoints.map((e) => (
              <tr key={e.key}>
                <td className="py-2 pr-2 pl-4">
                  <div className="flex items-center gap-2">
                    <MethodBadge method={e.method} />
                    <span className="font-mono text-[12.5px]">{e.path}</span>
                    {e.requires_auth ? <Lock className="size-3.5 text-subtle" aria-label="Requires authentication" /> : null}
                  </div>
                </td>
                <td className="hidden max-w-64 truncate px-2 py-2 text-muted md:table-cell">{e.summary ?? "—"}</td>
                <td className="py-2 pr-4 pl-2">
                  <div className="flex flex-wrap gap-1">
                    {e.parameters.length === 0 ? <span className="text-subtle">—</span> : null}
                    {e.parameters.map((p) => (
                      <Badge key={`${p.location}:${p.name}`} mono title={`${p.location}${p.required ? " · required" : ""}`}>
                        <span className="text-subtle">{p.location}:</span>
                        {p.name}
                        {p.required ? <span className="text-danger">*</span> : null}
                      </Badge>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

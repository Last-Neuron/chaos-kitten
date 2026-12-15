import { REPORT_EXTENSIONS, type ApiClient } from "../api/client";
import type { ReportFormat } from "../api/types";

export interface ReportFormatMeta {
  format: ReportFormat;
  label: string;
  ext: string;
  description: string;
}

export const REPORT_FORMATS: ReportFormatMeta[] = [
  { format: "html", label: "HTML report", ext: REPORT_EXTENSIONS.html, description: "Self-contained, interactive report to share with your team." },
  { format: "sarif", label: "SARIF 2.1.0", ext: REPORT_EXTENSIONS.sarif, description: "GitHub code scanning, IDEs and security dashboards." },
  { format: "json", label: "JSON", ext: REPORT_EXTENSIONS.json, description: "The full scan result for scripts, diffs and baselines." },
  { format: "markdown", label: "Markdown", ext: REPORT_EXTENSIONS.markdown, description: "GitHub-friendly summary for PR comments and job summaries." },
  { format: "junit", label: "JUnit XML", ext: REPORT_EXTENSIONS.junit, description: "CI test reports: one test case per endpoint × rule." },
  { format: "pdf", label: "PDF", ext: REPORT_EXTENSIONS.pdf, description: "Print-ready report for audits and hand-offs." },
];

/**
 * Open the HTML report in a new tab.
 *
 * Without a token the server URL can be opened directly. Otherwise (token
 * auth, or the in-browser demo backend) the report is fetched with
 * credentials and shown in a *sandboxed* iframe (opaque origin), so its
 * scripts can never read this dashboard's storage or token.
 */
export async function openHtmlReport(api: ApiClient, scanId: string, opts: { direct: boolean }): Promise<void> {
  if (opts.direct) {
    window.open(api.url(`/scans/${encodeURIComponent(scanId)}/report`, { format: "html", inline: 1 }), "_blank", "noopener,noreferrer");
    return;
  }
  // Must open synchronously inside the click handler or pop-up blockers interfere.
  const win = window.open("", "_blank");
  if (!win) throw new Error("The browser blocked the new tab. Allow pop-ups for this page, or download the report instead.");
  const doc = win.document;
  doc.title = "Chaos Kitten report";
  doc.body.textContent = "Fetching the report…";
  try {
    const file = await api.downloadReport(scanId, "html", { inline: true });
    const html = await file.blob.text();
    const style = doc.createElement("style");
    style.textContent = "html,body{margin:0;height:100%;background:#0c0a12}iframe{display:block;border:0;width:100%;height:100%}";
    doc.head.appendChild(style);
    const frame = doc.createElement("iframe");
    frame.setAttribute("sandbox", "allow-scripts allow-popups allow-popups-to-escape-sandbox");
    frame.setAttribute("title", file.filename);
    frame.srcdoc = html;
    doc.title = file.filename;
    doc.body.replaceChildren(frame);
    win.opener = null;
  } catch (error) {
    win.close();
    throw error;
  }
}

import { createBrowserRouter, createHashRouter, type RouteObject } from "react-router";

import { AppShell } from "./components/layout/AppShell";
import { RouteError } from "./components/layout/RouteError";
import { USE_HASH_ROUTER } from "./lib/env";
import { NewScanPage } from "./pages/NewScanPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { ScanDetailPage } from "./pages/ScanDetailPage";
import { ScansPage } from "./pages/ScansPage";
import { SettingsPage } from "./pages/SettingsPage";

export const routes: RouteObject[] = [
  {
    path: "/",
    element: <AppShell />,
    errorElement: <RouteError />,
    children: [
      { index: true, element: <OverviewPage /> },
      { path: "scans", element: <ScansPage /> },
      { path: "scans/new", element: <NewScanPage /> },
      { path: "scans/:scanId", element: <ScanDetailPage /> },
      { path: "profiles", element: <ProfilesPage /> },
      { path: "settings", element: <SettingsPage /> },
      { path: "*", element: <NotFoundPage /> },
    ],
  },
];

/**
 * The real app (served by `chaos-kitten serve` at "/") uses history routing;
 * the static demo build uses hash routing so it works under any sub-path
 * (e.g. https://chaos-kitten.vercel.app/demo/) without server rewrites.
 */
export function createAppRouter() {
  return USE_HASH_ROUTER ? createHashRouter(routes) : createBrowserRouter(routes);
}

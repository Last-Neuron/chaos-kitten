import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { createApiClient } from "./api/createClient";
import { adoptTokenFromLocation } from "./api/token";
import { App } from "./App";
import "./index.css";

// Before anything reads the URL: take a `#token=` handed over by
// `chaos-kitten serve` into this tab's session and drop it from the address bar.
adoptTokenFromLocation();

const container = document.getElementById("root");
if (!container) throw new Error("#root element missing from index.html");
const root = createRoot(container);

void createApiClient().then((client) => {
  root.render(
    <StrictMode>
      <App client={client} />
    </StrictMode>,
  );
});

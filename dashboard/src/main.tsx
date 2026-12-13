import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { createApiClient } from "./api/createClient";
import { App } from "./App";
import "./index.css";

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

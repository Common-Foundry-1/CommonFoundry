import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { applyTheme, readUiSettings } from "./hooks/useUiSettings";
import "./styles/tokens.css";
import "./styles/app.css";
import "./styles/features.css";
import "./styles/theme-dark.css";

// Before the first paint, so a dark wallet never flashes light.
applyTheme(readUiSettings().theme);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

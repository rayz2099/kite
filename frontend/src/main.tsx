import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { App } from "./App";
import { I18nProvider } from "./i18n";

// Linux WebKitGTK 无原生毛玻璃，首屏挂载前标记平台类以启用高不透明实体表面。
if (
  typeof navigator !== "undefined" &&
  /Linux/i.test(navigator.userAgent) &&
  !/Android/i.test(navigator.userAgent)
) {
  document.documentElement.classList.add("platform-linux");
}

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("missing #root mount element");
}

createRoot(rootEl).render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>,
);

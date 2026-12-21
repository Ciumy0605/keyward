// Prima di tutto: le policy Trusted Types devono esistere prima che React o
// chiunque altro tocchi un sink DOM.
import "./trustedTypes";
import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

// PWA: HTML is served network-first (see public/sw.js), so a new deploy is
// fetched immediately. When an updated worker takes control, reload ONCE so the
// running page swaps to the new assets — this is what keeps every device in sync
// and unsticks phones caching an old build. No reload on first install.
if ("serviceWorker" in navigator && import.meta.env.PROD) {
  const hadController = !!navigator.serviceWorker.controller;
  let reloaded = false;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (!hadController || reloaded) return;
    reloaded = true;
    window.location.reload();
  });
  window.addEventListener("load", () => {
    navigator.serviceWorker
      .register("/sw.js")
      .then((reg) => reg.update())
      .catch(() => undefined);
  });
}

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Gli header che la Static Web App mette su ogni risposta (CSP, Trusted Types,
// COOP/COEP/CORP). `vite preview` li riusa così una build locale si comporta
// come produzione: una violazione si vede qui, non dopo il deploy.
const swaHeaders: Record<string, string> = JSON.parse(
  readFileSync(new URL("./staticwebapp.config.json", import.meta.url), "utf-8")
).globalHeaders;

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      // kdbxweb usa @xmldom/xmldom solo se il runtime non ha DOMParser e
      // XMLSerializer nativi: un percorso Node, irraggiungibile nel browser.
      // Senza questo alias veniva imbarcato lo stesso, e il bundle spediva ai
      // client un pacchetto con cinque advisory aperte come codice morto.
      // Vedi src/stubs/xmldom-unused.ts.
      "@xmldom/xmldom": fileURLToPath(
        new URL("./src/stubs/xmldom-unused.ts", import.meta.url)
      ),
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://127.0.0.1:8000", changeOrigin: false },
    },
  },
  preview: {
    headers: swaHeaders,
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ["react", "react-dom", "react-router-dom", "zustand"],
        },
      },
    },
  },
});

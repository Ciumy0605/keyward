import { defineConfig, mergeConfig } from "vite";
import config from "../vite.config";

// Match production's same-origin /api proxy. Direct cross-origin test calls
// would hide a pre-CORS middleware rejection behind a browser network error.
export default mergeConfig(config, defineConfig({
  server: {
    host: "127.0.0.1",
    port: 5174,
    strictPort: true,
    proxy: { "/api": { target: "http://127.0.0.1:8001", changeOrigin: true } },
  },
}));

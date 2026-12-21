/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

// argon2-browser ships no types; we only use its dynamic `hash` API.
declare module "argon2-browser";
declare module "argon2-browser/dist/argon2-bundled.min.js";

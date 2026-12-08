import { defineConfig } from "vite";

// No framework plugin needed: esbuild compiles TSX with the automatic React runtime.
export default defineConfig({
  esbuild: { jsx: "automatic" },
  build: { outDir: "../backend/static", emptyOutDir: true },
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
});

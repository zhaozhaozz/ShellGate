import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies API (incl. the terminal WebSocket) and MCP calls to a
// locally running shellgate binary.
const target = process.env.SHELLGATE_DEV_API ?? "http://127.0.0.1:8080";
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target, changeOrigin: true, ws: true },
      "/mcp": { target, changeOrigin: true },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // xterm is the one heavy dependency; keep it in its own chunk.
    rollupOptions: { output: { manualChunks: { xterm: ["@xterm/xterm", "@xterm/addon-fit"] } } },
  },
});

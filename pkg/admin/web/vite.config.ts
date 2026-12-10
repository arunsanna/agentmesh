import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The build is written to ../static/dist, the folder the Go binary embeds.
// It is not committed.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: { outDir: "../static/dist", emptyOutDir: true },
  test: { environment: "node", include: ["src/**/*.test.ts"] },
  server: { proxy: { "/api": "http://127.0.0.1:9443" } },
});

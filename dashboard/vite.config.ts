import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

// The build goes into the Python package, so end users never need Node.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../pentrace/dashboard/static", emptyOutDir: true, chunkSizeWarningLimit: 1000 },
  // `npm run dev` talks to a running `pentrace dashboard --no-open`
  server: { proxy: { "/api": "http://127.0.0.1:8800" } },
});

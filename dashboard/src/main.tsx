import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ApiError, takeToken } from "./api";
import App from "./App";
import { savedTheme } from "./ui";
import "./index.css";

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      retry: (n, e) => !(e instanceof ApiError && [401, 404].includes(e.status)) && n < 2,
    },
  },
});

// Set the theme before the first paint (CSP forbids an inline script in index.html).
document.documentElement.dataset.theme = savedTheme();

const root = createRoot(document.getElementById("root")!);

if (!takeToken()) {
  root.render(
    <div className="mx-auto mt-24 max-w-lg rounded-lg border border-line bg-panel p-6 text-sm">
      <h1 className="glow cursor mb-2 font-mono text-lg font-bold tracking-[0.2em] text-accent">PENTRACE</h1>
      <p>
        Open the dashboard with the link printed by <code className="text-accent">pentrace dashboard</code>. It
        contains a one-time token for this launch.
      </p>
    </div>,
  );
} else {
  root.render(
    <StrictMode>
      <QueryClientProvider client={client}>
        <App />
      </QueryClientProvider>
    </StrictMode>,
  );
}

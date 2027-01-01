import { defineConfig, webkit } from "@playwright/test";
export default defineConfig({
  testDir: "e2e",
  timeout: 60000,
  workers: 1,
  retries: 0,
  use: {
    baseURL: process.env.SITE_URL ?? "http://127.0.0.1:4173/",
    reducedMotion: "reduce",
    trace: "retain-on-failure",
  },
  webServer: process.env.SITE_URL
    ? undefined
    : {
        command:
          "python3 -m http.server 4173 --bind 127.0.0.1 --directory dist",
        url: "http://127.0.0.1:4173/",
      },
  projects: [
    {
      name: "chromium",
      use: { browserName: "chromium", viewport: { width: 1440, height: 900 } },
    },
    {
      name: "firefox",
      use: { browserName: "firefox", viewport: { width: 820, height: 1100 } },
    },
    {
      name: "webkit",
      use: {
        browserName: "webkit",
        viewport: { width: 390, height: 844 },
        launchOptions: { executablePath: webkit.executablePath() },
      },
    },
  ],
});

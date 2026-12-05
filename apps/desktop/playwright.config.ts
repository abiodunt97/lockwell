import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'tests',
  workers: 1,
  use: {
    baseURL: 'http://127.0.0.1:4173',
    channel: process.env.LOCKWELL_PLAYWRIGHT_CHANNEL || undefined,
    screenshot: process.env.LOCKWELL_UI_SCREENSHOTS ? 'on' : 'off',
    viewport: { width: 520, height: 740 },
  },
  webServer: {
    command: 'npm run preview -- --host 127.0.0.1 --port 4173 --strictPort',
    url: 'http://127.0.0.1:4173',
  },
});

/// <reference types="vitest/config" />
import { readFileSync } from 'node:fs';
import { defineConfig, type Plugin } from 'vite';
import tailwindcss from '@tailwindcss/vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

const { version: appVersion } = JSON.parse(
  readFileSync(new URL('./package.json', import.meta.url), 'utf8')
) as { version: string };

/** Injects package.json version into index.html (dev + production single-file build). */
function htmlAppVersion(): Plugin {
  return {
    name: 'html-app-version',
    transformIndexHtml(html) {
      return html.replaceAll('%APP_VERSION%', appVersion);
    },
  };
}

export default defineConfig({
  plugins: [tailwindcss(), viteSingleFile(), htmlAppVersion()],
  resolve: {
    alias: {
      buffer: 'buffer',
      process: 'process/browser',
    },
  },
  define: {
    'process.env': {},
    global: 'globalThis',
  },
  optimizeDeps: {
    include: ['buffer', 'process'],
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});

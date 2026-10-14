import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  base: './',
  server: {
    strictPort: true,
    port: 5173,
    proxy: {
      '/api/v1': {
        target: process.env.XGATEWAY_API_PROXY ?? 'http://127.0.0.1:9091',
        changeOrigin: false,
      },
    },
  },
  build: { sourcemap: false, target: 'es2022' },
});

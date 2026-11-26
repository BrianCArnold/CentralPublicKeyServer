import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The production build is dropped straight into the API's wwwroot, so one process serves both
// the single page app and the endpoints it calls.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../CentralPublicKeyServer.Api/wwwroot',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://localhost:5080', changeOrigin: false },
      '/keys': { target: 'http://localhost:5080', changeOrigin: false },
    },
  },
});

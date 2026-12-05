import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        // The framework and the UI kit change far less often than the views:
        // a separate vendor chunk keeps them cached across console releases.
        manualChunks(id) {
          if (/node_modules\/(react|react-dom|scheduler|@mui|@emotion)\//.test(id)) return 'vendor'
        },
      },
    },
  },
  server: {
    // En dev, Vite proxie les appels API et WebSocket vers heliosd.
    proxy: {
      '/api': 'http://localhost:8080',
      '/ws': { target: 'ws://localhost:8080', ws: true },
    },
  },
})

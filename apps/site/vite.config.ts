import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: {
    __PANOPTES_INSTANCE_NAME__: JSON.stringify(process.env.PANOPTES_INSTANCE_NAME ?? ''),
  },
  build: {
    target: 'es2022',
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /[\\/]node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
              priority: 30,
            },
            {
              name: 'vendor-zod',
              test: /(?:[\\/]node_modules[\\/]zod[\\/]|[\\/]apps[\\/]site[\\/]src[\\/]zod-config\.ts$)/,
              priority: 25,
            },
            {
              name: 'vendor-icons',
              test: /[\\/]node_modules[\\/]@phosphor-icons[\\/]/,
              priority: 20,
            },
          ],
        },
      },
    },
  },
});

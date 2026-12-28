import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-noise-pipe/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'noise-pipe-python-kit.zip', prefix: 'noise-pipe-python-kit' }),
  ],
  build: {
    outDir: 'dist',
    sourcemap: true
  }
});

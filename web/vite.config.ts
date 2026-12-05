import fs from 'fs';
import path from 'path';
import { defineConfig, type Plugin } from 'vite';

function copyStaticWebBundle(): Plugin {
  return {
    name: 'ghost-tag-copy-static-bundle',
    closeBundle() {
      const webRoot = __dirname;
      const distDir = path.resolve(webRoot, 'dist');

      const filesToCopy = [
        'app.js',
        'supabase.js',
        'wordlist.js',
        'crypto-simulator.js',
        'styles.css',
        'favicon.ico',
        'favicon.png',
        'favicon.svg',
        'manifest.webmanifest',
        'technical.html',
        'vendor/argon2.umd.min.js',
        'technical/index.html',
      ];

      for (const rel of filesToCopy) {
        const src = path.join(webRoot, rel);
        const dest = path.join(distDir, rel);
        if (fs.existsSync(src)) {
          fs.mkdirSync(path.dirname(dest), { recursive: true });
          fs.copyFileSync(src, dest);
        }
      }

      const appDir = path.join(webRoot, 'app');
      if (fs.existsSync(appDir)) {
        const distAppDir = path.join(distDir, 'app');
        fs.mkdirSync(distAppDir, { recursive: true });
        for (const entry of fs.readdirSync(appDir)) {
          if (entry.endsWith('.html')) {
            fs.copyFileSync(path.join(appDir, entry), path.join(distAppDir, entry));
          }
        }
      }

      const assetsDir = path.join(webRoot, 'assets');
      if (fs.existsSync(assetsDir)) {
        const distAssetsDir = path.join(distDir, 'assets');
        fs.mkdirSync(distAssetsDir, { recursive: true });
        for (const entry of fs.readdirSync(assetsDir)) {
          if (entry.endsWith('.apk') || entry.endsWith('.apk.sha256')) {
            continue;
          }
          const src = path.join(assetsDir, entry);
          if (fs.statSync(src).isFile()) {
            fs.copyFileSync(src, path.join(distAssetsDir, entry));
          }
        }
      }
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [copyStaticWebBundle()],
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    sourcemap: false,
  },
  server: {
    port: 3000,
    open: true,
  },
});

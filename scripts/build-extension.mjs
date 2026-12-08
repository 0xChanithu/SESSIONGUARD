import { build as viteBuild } from 'vite';
import { build as esbuild } from 'esbuild';
import { cpSync, existsSync, mkdirSync, rmSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const distDir = resolve(rootDir, 'dist');

async function buildExtension() {
  console.log('[SessionGuard] Cleaning dist directory...');
  if (existsSync(distDir)) {
    rmSync(distDir, { recursive: true, force: true });
  }
  mkdirSync(distDir, { recursive: true });

  console.log('[SessionGuard] Building HTML pages (popup, dashboard, warning) via Vite...');
  await viteBuild({
    configFile: resolve(rootDir, 'vite.config.ts'),
  });

  console.log('[SessionGuard] Building background service worker (ESM) via esbuild...');
  await esbuild({
    entryPoints: [resolve(rootDir, 'src/background/service-worker.ts')],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'chrome120',
    outfile: resolve(distDir, 'background.js'),
    sourcemap: false,
    minify: true,
    define: {
      'process.env.NODE_ENV': '"production"',
    },
  });

  console.log('[SessionGuard] Building content script (IIFE) via esbuild...');
  await esbuild({
    entryPoints: [resolve(rootDir, 'src/content/content-entry.ts')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'chrome120',
    outfile: resolve(distDir, 'content-script.js'),
    sourcemap: false,
    minify: true,
    define: {
      'process.env.NODE_ENV': '"production"',
    },
  });

  console.log('[SessionGuard] Building optional main-world monitor (IIFE) via esbuild...');
  await esbuild({
    entryPoints: [resolve(rootDir, 'src/content/page-world-hook.ts')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'chrome120',
    outfile: resolve(distDir, 'page-world-hook.js'),
    sourcemap: false,
    minify: true,
    define: {
      'process.env.NODE_ENV': '"production"',
    },
  });

  console.log('[SessionGuard] Copying manifest.json and static assets...');
  cpSync(resolve(rootDir, 'manifest.json'), resolve(distDir, 'manifest.json'));

  const publicDir = resolve(rootDir, 'public');
  if (existsSync(publicDir)) {
    cpSync(publicDir, distDir, { recursive: true });
  }

  console.log('[SessionGuard] Build complete -> dist/');
}

buildExtension().catch((err) => {
  console.error('[SessionGuard] Build failed:', err);
  process.exit(1);
});

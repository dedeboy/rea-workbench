// Package the web app as Electron desktop builds for Windows, macOS and Linux.
// Usage:
//   node scripts/build-desktop.mjs                  # all targets
//   node scripts/build-desktop.mjs linux-arm64      # one or more platform-arch targets
// Env: ELECTRON_VERSION (default 45.8.2), RELEASE_DIR (default ./dist)
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { packager } from '@electron/packager';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const version = JSON.parse(fs.readFileSync(path.join(root, 'desktop', 'package.json'), 'utf8')).version;
const electronVersion = process.env.ELECTRON_VERSION || '45.8.2';
const releaseDir = path.resolve(process.env.RELEASE_DIR || path.join(root, 'dist'));
const stageDir = path.join(root, 'build', 'desktop-stage');
const outDir = path.join(root, 'build', 'desktop-out');

const ALL_TARGETS = [
  { platform: 'win32', arch: 'x64' },
  { platform: 'win32', arch: 'arm64' },
  { platform: 'darwin', arch: 'x64' },
  { platform: 'darwin', arch: 'arm64' },
  { platform: 'linux', arch: 'x64' },
  { platform: 'linux', arch: 'arm64' },
];
const only = process.argv.slice(2).filter((a) => !a.startsWith('-'));
const targets = only.length
  ? ALL_TARGETS.filter((t) => only.includes(`${t.platform}-${t.arch}`))
  : ALL_TARGETS;
if (!targets.length) throw new Error(`No matching targets. Valid: ${ALL_TARGETS.map((t) => `${t.platform}-${t.arch}`).join(', ')}`);

// Stage the Electron app: main process + the exact web app files.
fs.rmSync(stageDir, { recursive: true, force: true });
fs.mkdirSync(path.join(stageDir, 'web'), { recursive: true });
fs.copyFileSync(path.join(root, 'desktop', 'package.json'), path.join(stageDir, 'package.json'));
fs.copyFileSync(path.join(root, 'desktop', 'main.js'), path.join(stageDir, 'main.js'));
for (const f of ['index.html', 'styles.css']) fs.copyFileSync(path.join(root, f), path.join(stageDir, 'web', f));
for (const d of ['src', 'assets']) fs.cpSync(path.join(root, d), path.join(stageDir, 'web', d), { recursive: true });
fs.mkdirSync(outDir, { recursive: true });
fs.mkdirSync(releaseDir, { recursive: true });

for (const { platform, arch } of targets) {
  const key = `${platform}-${arch}`;
  console.log(`\n=== packaging ${key} (Electron ${electronVersion}) ===`);
  const icon = platform === 'win32' ? 'icon.ico' : platform === 'darwin' ? 'icon.icns' : 'icon.png';
  const appPaths = await packager({
    dir: stageDir,
    out: outDir,
    name: 'REA Workbench',
    platform,
    arch,
    electronVersion,
    overwrite: true,
    asar: true,
    prune: true,
    quiet: false,
    icon: path.join(root, 'desktop', icon),
    appVersion: version,
    appBundleId: 'dev.dedeboy.reaworkbench',
    appCategoryType: 'public.app-category.developer-tools',
    win32metadata: {
      CompanyName: 'dedeboy',
      FileDescription: 'REA Workbench — local-first reverse-engineering workbench',
      ProductName: 'REA Workbench',
      InternalName: 'REA Workbench',
      OriginalFilename: 'REA Workbench.exe',
    },
    electronLanguages: ['en-US'],
  });
  for (const appPath of appPaths) {
    const parent = path.dirname(appPath);
    const base = path.basename(appPath);
    const ext = platform === 'linux' ? 'tar.gz' : 'zip';
    const archive = path.join(releaseDir, `REA-Workbench-${version}-${key}.${ext}`);
    fs.rmSync(archive, { force: true });
    if (platform === 'linux') {
      execFileSync('tar', ['-czf', archive, '-C', parent, base], { stdio: 'inherit' });
    } else {
      execFileSync('zip', ['-r', '-y', '-q', archive, base], { cwd: parent, stdio: 'inherit' });
    }
    const mb = (fs.statSync(archive).size / (1024 * 1024)).toFixed(1);
    console.log(`asset: ${path.relative(root, archive)} (${mb} MB)`);
  }
}
console.log('\ndesktop builds done:');
for (const f of fs.readdirSync(releaseDir).filter((f) => f.startsWith('REA-Workbench-') && !f.endsWith('.apk')).sort()) console.log(' ', f);

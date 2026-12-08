import { spawnSync } from 'node:child_process';
import { mkdir, copyFile, access } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const release = process.argv.includes('--release');
const resources = path.join(root, 'desktop', 'resources');
const run = (command, args) => {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit', shell: false, windowsHide: true });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status || 1);
};
run('cargo', ['build', '-p', 'reid-cli', '--locked', '--offline', ...(release ? ['--release'] : [])]);
await mkdir(path.join(resources, 'engine'), { recursive: true });
const binary = process.platform === 'win32' ? 'reid.exe' : 'reid';
await copyFile(path.join(root, 'target', release ? 'release' : 'debug', binary), path.join(resources, 'engine', binary));
try { await access(path.join(resources, 'demo', 'profile.json')); }
catch { run(process.platform === 'win32' ? 'python' : 'python3', ['tools/create_demo.py', 'desktop/resources/demo', '--format', 'lime', '--modules', '--overlap-modules']); }
await mkdir(path.join(root, 'desktop', 'renderer', 'fonts'), { recursive: true });
for (const weight of [400, 500, 600, 700]) {
  await copyFile(path.join(root, 'node_modules', '@fontsource', 'manrope', 'files', `manrope-latin-${weight}-normal.woff2`), path.join(root, 'desktop', 'renderer', 'fonts', `manrope-${weight}.woff2`));
}
await copyFile(path.join(root, 'node_modules', '@fontsource', 'manrope', 'LICENSE'), path.join(resources, 'Manrope-OFL.txt'));
console.log(`Desktop resources ready (${release ? 'release' : 'development'} engine).`);

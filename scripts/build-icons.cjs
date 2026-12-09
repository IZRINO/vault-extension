const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('@playwright/test');

const SIZES = [16, 32, 48, 96, 128];
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const ROOT_DIR = path.resolve(__dirname, '..');
const SVG_PATH = path.join(__dirname, 'vault-icon.svg');
const ICON_DIR = path.join(ROOT_DIR, 'apps', 'extension', 'public', 'icon');

function findPlaywrightHeadlessShell() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const cacheDirs = [
    path.join(localAppData, 'ms-playwright'),
    path.join(os.homedir(), '.cache', 'ms-playwright'),
  ];
  for (const baseDir of cacheDirs) {
    if (!fs.existsSync(baseDir)) continue;
    const entries = fs.readdirSync(baseDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && entry.name.startsWith('chromium_headless_shell-'))
      .map((entry) => entry.name)
      .sort()
      .reverse();
    for (const dirName of entries) {
      const candidates = [
        path.join(baseDir, dirName, 'chrome-headless-shell-win64', 'chrome-headless-shell.exe'),
        path.join(baseDir, dirName, 'chrome-win', 'headless_shell.exe'),
        path.join(baseDir, dirName, 'chrome-headless-shell-linux', 'chrome-headless-shell'),
      ];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }
  return null;
}

function resolveBrowserExecutable() {
  const envBrowser = process.env.VAULT_ICON_BROWSER;
  if (envBrowser && envBrowser.trim()) {
    assert(fs.existsSync(envBrowser), `VAULT_ICON_BROWSER does not exist: ${envBrowser}`);
    return envBrowser;
  }

  const edgeCandidates = [
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  ];
  for (const candidate of edgeCandidates) {
    if (fs.existsSync(candidate)) return candidate;
  }

  const headlessShell = findPlaywrightHeadlessShell();
  if (headlessShell) return headlessShell;

  const pwChromium = chromium.executablePath();
  if (pwChromium && fs.existsSync(pwChromium)) return pwChromium;

  throw new Error('No headless Chromium/Edge executable found. Set VAULT_ICON_BROWSER to a valid browser path.');
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function validatePng(filePath, expectedSize) {
  const buf = fs.readFileSync(filePath);
  assert(buf.length > 24, `${filePath} is empty or truncated (${buf.length} bytes)`);
  assert(buf.subarray(0, 8).equals(PNG_MAGIC), `${filePath} has invalid PNG magic header`);
  assert.strictEqual(buf.toString('ascii', 12, 16), 'IHDR', `${filePath} missing IHDR chunk`);
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  assert.strictEqual(width, expectedSize, `${filePath} width ${width} !== ${expectedSize}`);
  assert.strictEqual(height, expectedSize, `${filePath} height ${height} !== ${expectedSize}`);
  return { bytes: buf.length, sha256: sha256Hex(buf), width, height };
}

async function main() {
  const svgBuffer = fs.readFileSync(SVG_PATH);
  const svgContent = svgBuffer.toString('utf8');
  const svgStats = {
    path: path.relative(ROOT_DIR, SVG_PATH).replaceAll('\\', '/'),
    bytes: svgBuffer.length,
    sha256: sha256Hex(svgBuffer),
  };

  fs.mkdirSync(ICON_DIR, { recursive: true });
  const executablePath = resolveBrowserExecutable();

  const browser = await chromium.launch({
    headless: true,
    executablePath,
  });

  const results = [];
  try {
    const context = await browser.newContext({
      viewport: { width: 128, height: 128 },
      deviceScaleFactor: 1,
    });
    const page = await context.newPage();
    await page.setContent(`<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <style>
      html, body { margin: 0; padding: 0; background: transparent; overflow: hidden; }
      svg { display: block; width: 100%; height: 100%; }
    </style>
  </head>
  <body>${svgContent}</body>
</html>`, { waitUntil: 'load' });

    for (const size of SIZES) {
      await page.setViewportSize({ width: size, height: size });
      const outPath = path.join(ICON_DIR, `${size}.png`);
      await page.screenshot({
        path: outPath,
        omitBackground: true,
        type: 'png',
      });
      const info = validatePng(outPath, size);
      results.push({
        size,
        path: path.relative(ROOT_DIR, outPath).replaceAll('\\', '/'),
        ...info,
      });
    }
    await context.close();
  } finally {
    await browser.close();
  }

  console.log(`Source: ${svgStats.path} | ${svgStats.bytes} B | sha256:${svgStats.sha256}`);
  for (const item of results) {
    console.log(`${item.path} | ${item.width}x${item.height} | ${item.bytes} B | sha256:${item.sha256}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

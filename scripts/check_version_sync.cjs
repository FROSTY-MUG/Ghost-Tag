#!/usr/bin/env node
/**
 * Verifies that all version manifests and docs/CANONICAL-STATUS.md agree on the
 * exact semantic version and build number, and that no untagged version is
 * claimed as released.
 */
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const root = path.resolve(__dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

function fail(msg) {
  console.error(`[check_version_sync] FAIL: ${msg}`);
  process.exitCode = 1;
}

const rootPkg = JSON.parse(read('package.json'));
const appJson = JSON.parse(read('app.json'));
const webPkg = JSON.parse(read('web/package.json'));
const buildGradle = read('android/app/build.gradle');
const pbxproj = read('ios/GhostTag.xcodeproj/project.pbxproj');
const canonicalStatus = read('docs/CANONICAL-STATUS.md');

const expectedVersion = rootPkg.version;
if (!/^\d+\.\d+\.\d+$/.test(expectedVersion)) {
  fail(`package.json version "${expectedVersion}" is not valid semver`);
}

if (appJson.version !== expectedVersion) {
  fail(`app.json version "${appJson.version}" !== "${expectedVersion}"`);
}

if (webPkg.version !== expectedVersion) {
  fail(`web/package.json version "${webPkg.version}" !== "${expectedVersion}"`);
}

const androidVersionNameMatch = buildGradle.match(/versionName\s+"([^"]+)"/);
if (!androidVersionNameMatch || androidVersionNameMatch[1] !== expectedVersion) {
  fail(
    `android/app/build.gradle versionName "${androidVersionNameMatch ? androidVersionNameMatch[1] : 'MISSING'}" !== "${expectedVersion}"`,
  );
}

const androidVersionCodeMatch = buildGradle.match(/versionCode\s+(\d+)/);
if (!androidVersionCodeMatch) {
  fail('android/app/build.gradle versionCode missing');
}
const androidVersionCode = androidVersionCodeMatch ? Number(androidVersionCodeMatch[1]) : null;

const iosMarketingMatches = [...pbxproj.matchAll(/MARKETING_VERSION\s*=\s*([^;]+);/g)].map((m) => m[1].trim());
if (iosMarketingMatches.length === 0) {
  fail('ios/GhostTag.xcodeproj/project.pbxproj MARKETING_VERSION missing');
}
for (const v of iosMarketingMatches) {
  if (v !== expectedVersion) {
    fail(`ios MARKETING_VERSION "${v}" !== "${expectedVersion}"`);
  }
}

const iosBuildMatches = [...pbxproj.matchAll(/CURRENT_PROJECT_VERSION\s*=\s*(\d+);/g)].map((m) => Number(m[1]));
if (iosBuildMatches.length === 0) {
  fail('ios/GhostTag.xcodeproj/project.pbxproj CURRENT_PROJECT_VERSION missing');
}
for (const b of iosBuildMatches) {
  if (androidVersionCode !== null && b !== androidVersionCode) {
    fail(`ios CURRENT_PROJECT_VERSION "${b}" !== android versionCode "${androidVersionCode}"`);
  }
}

const canonicalVerMatch = canonicalStatus.match(/\*\*Current Development Version\*\*\s*\|\s*`([^`]+)`/);
if (!canonicalVerMatch || canonicalVerMatch[1] !== expectedVersion) {
  fail(
    `docs/CANONICAL-STATUS.md Current Development Version "${canonicalVerMatch ? canonicalVerMatch[1] : 'MISSING'}" !== "${expectedVersion}"`,
  );
}

// Check git tags if git is available to ensure untagged version is not claimed released
try {
  const tagsRaw = execSync('git tag --list', { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const tags = new Set(tagsRaw.split(/\r?\n/).map((t) => t.trim()).filter(Boolean));
  const tagName = `v${expectedVersion}`;
  if (!tags.has(tagName)) {
    const releasedClaimRe = new RegExp(`\\*\\*${tagName.replace('.', '\\.')} Status\\*\\*\\s*\\|\\s*\\*\\*RELEASED`, 'i');
    if (releasedClaimRe.test(canonicalStatus)) {
      fail(`docs/CANONICAL-STATUS.md claims ${tagName} is RELEASED, but git tag ${tagName} does not exist`);
    }
    const projectStatusPath = path.join(root, 'PROJECT-STATUS.md');
    if (fs.existsSync(projectStatusPath)) {
      const ps = fs.readFileSync(projectStatusPath, 'utf8');
      if (new RegExp(`Latest Published Release[^\\n]*${tagName}`, 'i').test(ps)) {
        fail(`PROJECT-STATUS.md claims Latest Published Release is ${tagName}, but git tag ${tagName} does not exist`);
      }
    }
  }
} catch {
  // Ignore if git is not available in a packaged environment
}

if (!process.exitCode) {
  console.log(
    `[check_version_sync] PASS: version=${expectedVersion}, build=${androidVersionCode}, manifests=5, canonical=docs/CANONICAL-STATUS.md`,
  );
}

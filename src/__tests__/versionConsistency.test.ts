export {};

declare const __dirname: string;

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '../..');

describe('Version & Canonical Status Consistency', () => {
  test('all 5 manifests and docs/CANONICAL-STATUS.md agree on version and build number', () => {
    const rootPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const appJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'app.json'), 'utf8'));
    const webPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'web/package.json'), 'utf8'));
    const buildGradle = fs.readFileSync(path.join(ROOT, 'android/app/build.gradle'), 'utf8');
    const pbxproj = fs.readFileSync(path.join(ROOT, 'ios/GhostTag.xcodeproj/project.pbxproj'), 'utf8');
    const canonicalStatus = fs.readFileSync(path.join(ROOT, 'docs/CANONICAL-STATUS.md'), 'utf8');

    const expectedVersion = rootPkg.version;
    expect(expectedVersion).toMatch(/^\d+\.\d+\.\d+$/);
    expect(appJson.version).toBe(expectedVersion);
    expect(webPkg.version).toBe(expectedVersion);

    const androidVersionName = buildGradle.match(/versionName\s+"([^"]+)"/)?.[1];
    expect(androidVersionName).toBe(expectedVersion);

    const androidVersionCode = Number(buildGradle.match(/versionCode\s+(\d+)/)?.[1]);
    expect(Number.isInteger(androidVersionCode)).toBe(true);
    expect(androidVersionCode).toBeGreaterThanOrEqual(8);

    const iosMarketing = [...pbxproj.matchAll(/MARKETING_VERSION\s*=\s*([^;]+);/g)].map((m) => m[1].trim());
    expect(iosMarketing.length).toBeGreaterThanOrEqual(2);
    for (const v of iosMarketing) {
      expect(v).toBe(expectedVersion);
    }

    const iosBuild = [...pbxproj.matchAll(/CURRENT_PROJECT_VERSION\s*=\s*(\d+);/g)].map((m) => Number(m[1]));
    expect(iosBuild.length).toBeGreaterThanOrEqual(2);
    for (const b of iosBuild) {
      expect(b).toBe(androidVersionCode);
    }

    const canonicalVersion = canonicalStatus.match(/\*\*Current Development Version\*\*\s*\|\s*`([^`]+)`/)?.[1];
    expect(canonicalVersion).toBe(expectedVersion);
  });
});

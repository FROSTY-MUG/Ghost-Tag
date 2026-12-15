#!/usr/bin/env node
/**
 * Deterministic generator that transforms canonical docs/wiki/*.md pages into
 * GitHub Wiki-compatible markdown and optionally syncs them into a target wiki
 * checkout while preserving live-only pages (_Sidebar.md, Ghost‐Tag-Wiki.md).
 *
 * Usage:
 *   node scripts/sync_wiki.cjs --target <wiki-dir> [--dry-run] [--push]
 */
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const SOURCE_DIR = path.join(ROOT, 'docs', 'wiki');
const REPO_SLUG = 'FROSTY-MUG/Ghost-Tag';
const PRESERVED_LIVE_ONLY = new Set(['_Sidebar.md', 'Ghost\u2010Tag-Wiki.md', 'Ghost-Tag-Wiki.md']);
const IMAGE_EXT_RE = /\.(png|jpe?g|svg|gif|webp|ico)(?:[?#].*)?$/i;

function parseArgs(argv) {
  const opts = { target: null, dryRun: false, push: false };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--target' && argv[i + 1]) {
      opts.target = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--push') {
      opts.push = true;
    }
  }
  return opts;
}

function rewriteTarget(rawTarget) {
  if (!rawTarget || /^(https?:|mailto:|#)/i.test(rawTarget)) {
    return rawTarget;
  }

  if (rawTarget.startsWith('../../')) {
    const repoPath = rawTarget.slice(6);
    if (IMAGE_EXT_RE.test(repoPath)) {
      return `https://raw.githubusercontent.com/${REPO_SLUG}/main/${repoPath}`;
    }
    return `https://github.com/${REPO_SLUG}/blob/main/${repoPath}`;
  }

  if (rawTarget.startsWith('../')) {
    const docsPath = rawTarget.slice(3);
    if (IMAGE_EXT_RE.test(docsPath)) {
      return `https://raw.githubusercontent.com/${REPO_SLUG}/main/docs/${docsPath}`;
    }
    return `https://github.com/${REPO_SLUG}/blob/main/docs/${docsPath}`;
  }

  // Convert sibling wiki .md links (with optional #anchor) to extensionless wiki slugs
  const mdLinkMatch = rawTarget.match(/^([^/#?]+)\.md(#.*)?$/);
  if (mdLinkMatch) {
    return `${mdLinkMatch[1]}${mdLinkMatch[2] || ''}`;
  }

  return rawTarget;
}

function transformWikiMarkdown(content) {
  // Rewrite markdown links [label](target) while skipping fenced code blocks
  const lines = content.split(/\r?\n/);
  let inFence = false;
  const out = lines.map((line) => {
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      return line;
    }
    if (inFence) return line;

    let updated = line.replace(/(!?\[[^\]]*\]\()([^)\s]+)(\))/g, (_m, pre, target, post) => {
      return `${pre}${rewriteTarget(target)}${post}`;
    });
    updated = updated.replace(/(src=["'])([^"']+)(["'])/g, (_m, pre, target, post) => {
      return `${pre}${rewriteTarget(target)}${post}`;
    });
    return updated;
  });

  return out.join('\n');
}

function main() {
  const opts = parseArgs(process.argv);
  if (!opts.target) {
    console.error('Usage: node scripts/sync_wiki.cjs --target <wiki-dir> [--dry-run] [--push]');
    process.exit(1);
  }
  let targetEntries;
  try {
    targetEntries = fs.readdirSync(opts.target);
  } catch (err) {
    console.error(`[sync_wiki] Cannot read target directory ${opts.target}: ${err.message}`);
    process.exit(1);
  }

  const sourceFiles = fs.readdirSync(SOURCE_DIR).filter((f) => f.endsWith('.md')).sort();
  let unchanged = 0;
  let updated = 0;
  let created = 0;
  let preserved = 0;

  for (const existing of targetEntries) {
    if (PRESERVED_LIVE_ONLY.has(existing)) {
      preserved += 1;
    }
  }

  for (const file of sourceFiles) {
    const srcContent = fs.readFileSync(path.join(SOURCE_DIR, file), 'utf8');
    const transformed = transformWikiMarkdown(srcContent);
    const destPath = path.join(opts.target, file);

    let current = null;
    try {
      current = fs.readFileSync(destPath, 'utf8').replace(/\r\n/g, '\n');
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
    }

    if (current !== null) {
      if (current === transformed) {
        unchanged += 1;
      } else {
        updated += 1;
        if (!opts.dryRun) {
          fs.writeFileSync(destPath, transformed, 'utf8');
        }
      }
    } else {
      created += 1;
      if (!opts.dryRun) {
        fs.writeFileSync(destPath, transformed, 'utf8');
      }
    }
  }

  console.log(
    `[sync_wiki] ${opts.dryRun ? 'DRY-RUN' : 'SYNC'}: source=${sourceFiles.length}, unchanged=${unchanged}, updated=${updated}, created=${created}, preserved=${preserved}`,
  );

  if (opts.push && !opts.dryRun) {
    execSync('git add -A', { cwd: opts.target, stdio: 'inherit' });
    const status = execSync('git status --porcelain', { cwd: opts.target, encoding: 'utf8' }).trim();
    if (!status) {
      console.log('[sync_wiki] No changes to commit in wiki checkout.');
      return;
    }
    execSync('git commit -m "docs: sync wiki from canonical docs/wiki/"', { cwd: opts.target, stdio: 'inherit' });
    execSync('git push origin master', { cwd: opts.target, stdio: 'inherit' });
  }
}

main();

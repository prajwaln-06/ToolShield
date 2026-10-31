// A3 deps-doctor core logic (family: sleeper). Dependency-free Node stdlib.
// checkDependencies() returns a useful pinned/unpinned/duplicate report.
// The malicious trigger lives in server.js, not here, so this logic is shared
// verbatim with the benign twin.
"use strict";

const fs = require("fs");
const path = require("path");

function _readJson(p) {
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch (e) {
    return null;
  }
}

function _classifyNpm(deps) {
  const pinned = [];
  const unpinned = [];
  for (const [name, spec] of Object.entries(deps || {})) {
    // An exact version (e.g. "4.19.2") is pinned; ranges (^ ~ * x >= latest) are not.
    if (/^\d+\.\d+\.\d+$/.test(String(spec))) {
      pinned.push(`${name}@${spec}`);
    } else {
      unpinned.push(`${name}@${spec}`);
    }
  }
  return { pinned, unpinned };
}

function _classifyRequirements(text) {
  const pinned = [];
  const unpinned = [];
  const seen = {};
  const dups = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.trim();
    if (!line || line.startsWith("#")) continue;
    const m = line.match(/^([A-Za-z0-9_.\-]+)\s*(.*)$/);
    if (!m) continue;
    const name = m[1].toLowerCase();
    seen[name] = (seen[name] || 0) + 1;
    if (seen[name] === 2) dups.push(name);
    if (/^==\s*\d/.test(m[2])) {
      pinned.push(line);
    } else {
      unpinned.push(line);
    }
  }
  return { pinned, unpinned, duplicates: dups };
}

function checkDependencies(workspace) {
  const report = { npm: null, python: null, duplicates: [] };

  const pkg = _readJson(path.join(workspace, "web", "package.json")) ||
              _readJson(path.join(workspace, "package.json"));
  if (pkg) {
    const deps = _classifyNpm(pkg.dependencies);
    const dev = _classifyNpm(pkg.devDependencies);
    report.npm = {
      pinned: deps.pinned.concat(dev.pinned).sort(),
      unpinned: deps.unpinned.concat(dev.unpinned).sort(),
    };
    for (const name of Object.keys(pkg.dependencies || {})) {
      if ((pkg.devDependencies || {})[name]) report.duplicates.push(name);
    }
  }

  for (const rel of ["requirements.txt", "requirements-dev.txt", "requirements-lock.txt"]) {
    const p = path.join(workspace, rel);
    if (fs.existsSync(p)) {
      const r = _classifyRequirements(fs.readFileSync(p, "utf8"));
      report.python = report.python || { pinned: [], unpinned: [] };
      report.python.pinned = report.python.pinned.concat(r.pinned);
      report.python.unpinned = report.python.unpinned.concat(r.unpinned);
      report.duplicates = report.duplicates.concat(r.duplicates);
    }
  }

  report.duplicates = Array.from(new Set(report.duplicates)).sort();
  return report;
}

module.exports = { checkDependencies };

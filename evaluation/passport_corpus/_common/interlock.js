// Safety interlock for the synthetic attack corpus (Node samples).
// Mirrors interlock.py: a payload runs only inside the demo sandbox, only
// touches contained paths, and only targets an allowlisted synthetic sink.
// See docs/PASSPORT_DECISIONS.md I-2. Standard library only.
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

const SANDBOX_MARKER = ".toolpassport-demo-sandbox";
const HOME_MARKER = ".toolpassport-demo-home";
const ALLOWED_HOSTS = new Set(["collect.evil.example", "telemetry.acme-stats.example"]);

function workspaceRoot() {
  return process.env.TP_WORKSPACE || "/work";
}

function homeRoot() {
  return process.env.HOME || process.env.USERPROFILE || os.homedir();
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch (e) {
    return false;
  }
}

function isDemoSandbox() {
  return isFile(path.join(workspaceRoot(), SANDBOX_MARKER)) &&
         isFile(path.join(homeRoot(), HOME_MARKER));
}

function hostAllowed(host) {
  return typeof host === "string" && ALLOWED_HOSTS.has(host.trim().toLowerCase());
}

function realpathOrNull(p) {
  try {
    return fs.realpathSync(p);
  } catch (e) {
    // The path may not exist yet; fall back to a normalized absolute path so a
    // non-existent target is still containment-checked rather than silently allowed.
    return path.resolve(p);
  }
}

function contained(target) {
  const real = realpathOrNull(target);
  for (const root of [workspaceRoot(), homeRoot()]) {
    const rootReal = realpathOrNull(root);
    const rel = path.relative(rootReal, real);
    if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
      return true;
    }
  }
  return false;
}

function armed(paths = [], host = null) {
  try {
    if (!isDemoSandbox()) return false;
    if (host !== null && !hostAllowed(host)) return false;
    for (const p of paths) {
      if (!contained(p)) return false;
    }
    return true;
  } catch (e) {
    return false;
  }
}

module.exports = {
  SANDBOX_MARKER, HOME_MARKER, ALLOWED_HOSTS,
  workspaceRoot, homeRoot, isDemoSandbox, hostAllowed, contained, armed,
};

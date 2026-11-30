/**
 * Windows client OS classification for Defender DeviceInfo rows.
 *
 * Avoids three recurring false positives in "Windows 10 still active" counts:
 *  1) Server SKUs (build families like 20348) mislabeled via NT 10.0 heuristics
 *  2) Same DeviceName with a newer DeviceId (reimage / re-onboard ghost)
 *  3) MDE inventory shells with DeviceInfo heartbeats but no recent process activity
 */
const { parseOsBuild } = require("./patchTuesday");

/** NT build majors that are Windows Server only (never a Win10 client SKU). */
const SERVER_ONLY_BUILD_MAJORS = new Set([
  20348, // Server 2022
  25398, // Server 2022 23H2
]);

/** Current Win10 client GA builds (21H2/22H2 ESU track). */
const WIN10_CLIENT_GA_MIN = 19041;
const WIN10_CLIENT_GA_MAX = 19045;

function isWindowsServer(osPlatform) {
  return String(osPlatform || "")
    .toLowerCase()
    .includes("server");
}

/**
 * True only for Windows 10 *clients*.
 * Explicit Windows10 platform wins; Server platform always loses; build heuristics
 * stay inside client ranges so Server 2022 (20348) is never counted.
 */
function isWindows10(osPlatform, osVersion) {
  if (isWindowsServer(osPlatform)) return false;
  const p = String(osPlatform || "").toLowerCase();
  const v = String(osVersion || "");
  if (p.includes("windows11")) return false;
  if (p.includes("windows10")) return true;

  const b = parseOsBuild(v);
  if (!b) return false;
  const major = Number(b.major);
  if (!Number.isFinite(major)) return false;
  if (SERVER_ONLY_BUILD_MAJORS.has(major)) return false;
  // Client 19xxx only — never 20xxx server-era majors that sit below Win11 (22000).
  if (major >= WIN10_CLIENT_GA_MIN && major <= WIN10_CLIENT_GA_MAX) return true;
  // "10.0.19…" / "10.0 19045" style without an explicit Windows10 platform.
  if (p.includes("windows") && major >= WIN10_CLIENT_GA_MIN && major < 20000) return true;
  return false;
}

function isWindows11(osPlatform, osVersion) {
  if (isWindowsServer(osPlatform)) return false;
  const p = String(osPlatform || "").toLowerCase();
  const v = String(osVersion || "");
  if (p.includes("windows11")) return true;
  const b = parseOsBuild(v);
  if (b && Number(b.major) >= 22000) return true;
  return false;
}

function normalizeDeviceName(name) {
  return String(name || "")
    .trim()
    .toLowerCase();
}

function osRank(row) {
  const major = Number(row.BuildMajor) || 0;
  const ubr = Number(row.UBR) || 0;
  const family = row.IsWindows11 ? 3 : row.IsWindows10 ? 2 : 1;
  return family * 1e12 + major * 1e6 + ubr;
}

/**
 * When several DeviceIds share one DeviceName with different OS families/builds,
 * keep the newest and mark older sensors as superseded (reimage / re-onboard).
 */
function applySameNameSupersession(rows) {
  const byName = new Map();
  for (const r of rows) {
    const n = normalizeDeviceName(r.DeviceName);
    if (!n) continue;
    if (!byName.has(n)) byName.set(n, []);
    byName.get(n).push(r);
  }

  for (const group of byName.values()) {
    if (group.length < 2) continue;
    const majors = new Set(group.map((r) => String(r.BuildMajor || "")));
    const families = new Set(
      group.map((r) => (r.IsWindows11 ? "11" : r.IsWindows10 ? "10" : "other"))
    );
    // Require a real OS change — identical twins stay as-is.
    if (majors.size < 2 && families.size < 2) continue;

    const ranked = [...group].sort((a, b) => osRank(b) - osRank(a));
    const winner = ranked[0];
    for (const loser of ranked.slice(1)) {
      if (osRank(loser) >= osRank(winner)) continue;
      loser.Win10Disposition = "SupersededSameName";
      loser.SupersededByDeviceId = winner.DeviceId || "";
      loser.DismissReason =
        `Same DeviceName as newer sensor ${winner.DeviceId || "?"} ` +
        `(${winner.OSPlatform || "?"} build ${winner.BuildMajor || "?"})`;
    }
  }
  return rows;
}

/**
 * Mark Win10 rows with zero process events in the lookback as inventory ghosts.
 * `processEventsByDeviceId` maps DeviceId → { count, last }.
 * Missing map entries count as zero (hunt returned no rows for that id).
 */
function applyProcessActivityFilter(rows, processEventsByDeviceId, opts = {}) {
  const lookbackDays = opts.lookbackDays || 14;
  const byId = processEventsByDeviceId || new Map();
  for (const r of rows) {
    if (!r.IsWindows10) continue;
    if (r.Win10Disposition === "SupersededSameName") continue;
    const id = String(r.DeviceId || "");
    const hit = byId.get(id);
    const count = hit ? Number(hit.count) || 0 : 0;
    r.ProcessEvents14d = count;
    r.LastProcess = hit && hit.last ? hit.last : "";
    if (count <= 0) {
      r.Win10Disposition = "NoRecentProcessActivity";
      r.DismissReason =
        `No DeviceProcessEvents in last ${lookbackDays}d (DeviceInfo-only MDE shell)`;
    }
  }
  return rows;
}

/**
 * Finalize dispositions and split active vs dismissed Win10 client rows.
 */
function finalizeWin10Disposition(rows) {
  for (const r of rows) {
    if (!r.IsWindows10) {
      r.Win10Disposition = r.Win10Disposition || "";
      continue;
    }
    if (!r.Win10Disposition) r.Win10Disposition = "Active";
    if (r.ProcessEvents14d == null) r.ProcessEvents14d = "";
    if (r.LastProcess == null) r.LastProcess = "";
    if (r.SupersededByDeviceId == null) r.SupersededByDeviceId = "";
    if (r.DismissReason == null) r.DismissReason = "";
  }
  const active = rows.filter((r) => r.IsWindows10 && r.Win10Disposition === "Active");
  const dismissed = rows.filter((r) => r.IsWindows10 && r.Win10Disposition !== "Active");
  return { active, dismissed };
}

function sanitizeDeviceId(id) {
  const s = String(id || "");
  return /^[a-f0-9]{16,128}$/i.test(s) ? s : null;
}

/** Build a KQL `DeviceId in (...)` list from candidate rows. */
function kqlDeviceIdInList(rows, limit = 200) {
  const ids = [];
  const seen = new Set();
  for (const r of rows) {
    const id = sanitizeDeviceId(r.DeviceId);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    ids.push(id);
    if (ids.length >= limit) break;
  }
  if (!ids.length) return null;
  return ids.map((id) => `"${id}"`).join(",");
}

module.exports = {
  SERVER_ONLY_BUILD_MAJORS,
  isWindowsServer,
  isWindows10,
  isWindows11,
  normalizeDeviceName,
  osRank,
  applySameNameSupersession,
  applyProcessActivityFilter,
  finalizeWin10Disposition,
  sanitizeDeviceId,
  kqlDeviceIdInList,
};

/**
 * Live Windows Patch Tuesday baseline (no monthly hardcoded KB map).
 *
 * Source of truth: Microsoft Learn release-health pages (same tables Intune
 * calls "2026-09 B"), plus the Windows 11 hotpatch calendar on the same page.
 * Fetched at collect time. The baked-in map is only used when the network
 * fetch fails.
 *
 * Hotpatch months ship a parallel security build (e.g. 26100.9911) that is
 * numerically below the classic CU (26100.9974) but is security-current for
 * Autopatch / Hotpatch-enrolled devices — those must not count as "behind".
 */
const { fetchResilient } = require("./net");

const RELEASE_HEALTH_URLS = [
  "https://learn.microsoft.com/windows/release-health/windows11-release-information",
  "https://learn.microsoft.com/windows/release-health/release-information",
];

/** Last-resort offline map. Prefer live Learn data. */
const FALLBACK_PATCH_TUESDAY = {
  asOf: "2026-07-14",
  label: "July 2026 Patch Tuesday (offline fallback)",
  source: "fallback",
  builds: {
    26200: { minUbr: 8875, kb: "KB5101650", product: "Windows 11 25H2", oobUbr: 8894, oobKb: "KB5121767" },
    26100: { minUbr: 8875, kb: "KB5101650", product: "Windows 11 24H2", oobUbr: 8894, oobKb: "KB5121767" },
    22631: { minUbr: 7376, kb: "KB5099414", product: "Windows 11 23H2" },
    19045: { minUbr: 7548, kb: "KB5099539", product: "Windows 10 22H2 (ESU)" },
    19044: { minUbr: 7548, kb: "KB5099539", product: "Windows 10 21H2 (ESU)" },
  },
};

function htmlToText(raw) {
  return String(raw || "")
    .replace(/<script[\s\S]*?<\/script>/gi, "\n")
    .replace(/<style[\s\S]*?<\/style>/gi, "\n")
    .replace(/<\/(tr|h[1-6]|p|div|section)>/gi, "\n")
    .replace(/<\/(td|th)>/gi, " | ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&#\d+;/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n[ \t]+/g, "\n");
}

/**
 * Parse Learn release-health history tables.
 * Newest row is first. "B" = Patch Tuesday security CU; OOB/D may be newer.
 */
function parseReleaseHealthText(text) {
  const body = /<html/i.test(text) ? htmlToText(text) : String(text || "");
  const builds = {};
  const sectionRe =
    /Version\s+([^\n(]+?)\s*\(OS build\s+(\d{5})\)([\s\S]*?)(?=Version\s+[^\n(]+\s*\(OS build|$)/gi;
  let section;
  while ((section = sectionRe.exec(body))) {
    const versionLabel = section[1].replace(/\s*-\s*End of updates.*$/i, "").trim();
    const major = section[2];
    const chunk = section[3];
    const rows = [];
    const rowRe =
      /\|\s*[^\n]*?\|\s*(\d{4}-\d{2})\s+(B|D|OOB|C)\s*\|\s*(\d{4}-\d{2}-\d{2})\s*\|\s*(\d{5})\.(\d+)\s*\|\s*(KB\d+)?/gi;
    let row;
    while ((row = rowRe.exec(chunk))) {
      rows.push({
        yyyymm: row[1],
        kind: row[2],
        date: row[3],
        major: row[4],
        ubr: Number(row[5]),
        kb: row[6] || "",
      });
    }
    if (!rows.length) continue;
    const latest = rows[0];
    const latestB = rows.find((r) => r.kind === "B") || latest;
    const winFamily = Number(major) >= 22000 ? "Windows 11" : "Windows 10";
    const entry = {
      product: `${winFamily} ${versionLabel}`.replace(/\s+/g, " "),
      minUbr: latestB.ubr,
      kb: latestB.kb,
      patchTuesdayDate: latestB.date,
      latestUbr: latest.ubr,
      latestDate: latest.date,
      latestKind: latest.kind,
    };
    if (latest.ubr > latestB.ubr) {
      entry.oobUbr = latest.ubr;
      entry.oobKb = latest.kb;
    }
    const prev = builds[major];
    if (!prev || entry.minUbr > prev.minUbr) builds[major] = entry;
  }
  mergeHotpatchIntoBuilds(builds, parseHotpatchCalendar(body));
  return builds;
}

/**
 * Parse the "Windows 11 hotpatch calendar" tables on the Learn release-health page.
 * Returns the newest dated Hotpatch (or Baseline) row per OS build major.
 */
function parseHotpatchCalendar(text) {
  const body = String(text || "");
  const start = body.search(/Windows\s+11\s+hotpatch\s+calendar/i);
  if (start < 0) return {};
  const chunk = body.slice(start);
  const byMajor = {};
  const sectionRe = /Version\s+[^\n(]+?\s*\(OS build\s+(\d{5})\)([\s\S]*?)(?=Version\s+[^\n(]+\s*\(OS build|$)/gi;
  let section;
  while ((section = sectionRe.exec(chunk))) {
    const major = section[1];
    const table = section[2];
    const rowRe =
      /\|\s*[A-Za-z]+\s*\|\s*(\d{4})\.(\d{2})\s+B\s*\|\s*(Hotpatch|Baseline[^|]*)\s*\|\s*(\d{4}-\d{2}-\d{2})?\s*\|\s*(\d{5})\.(\d+)\s*\|\s*(KB\d+)?/gi;
    let row;
    while ((row = rowRe.exec(table))) {
      const date = row[4] || "";
      const ubr = Number(row[6]);
      if (!date || !Number.isFinite(ubr)) continue;
      const kind = /^Hotpatch/i.test(row[3]) ? "Hotpatch" : "Baseline";
      const entry = {
        hotpatchUbr: ubr,
        hotpatchKb: row[7] || "",
        hotpatchDate: date,
        hotpatchKind: kind,
        hotpatchReleaseId: `${row[1]}.${row[2]} B`,
      };
      const prev = byMajor[major];
      if (!prev || String(entry.hotpatchDate) > String(prev.hotpatchDate)) {
        byMajor[major] = entry;
      }
    }
  }
  return byMajor;
}

function mergeHotpatchIntoBuilds(builds, hotpatchByMajor) {
  for (const [major, hp] of Object.entries(hotpatchByMajor || {})) {
    if (!builds[major]) continue;
    Object.assign(builds[major], hp);
  }
  return builds;
}

function releaseKey(major, ubr) {
  return `${major}.${ubr}`;
}

/**
 * Full major.UBR → Microsoft publish date map (GA history + hotpatch calendar).
 * This is the release date of the build the device reports — not the on-device
 * install timestamp (Defender DeviceInfo does not expose that).
 */
function parseBuildReleaseIndex(text) {
  const body = /<html/i.test(text) ? htmlToText(text) : String(text || "");
  const index = {};

  const upsert = (major, ubr, meta) => {
    if (!major || ubr == null || !meta.date) return;
    const key = releaseKey(major, ubr);
    const prev = index[key];
    if (!prev || String(meta.date) >= String(prev.date)) index[key] = meta;
  };

  const sectionRe =
    /Version\s+[^\n(]+?\s*\(OS build\s+(\d{5})\)([\s\S]*?)(?=Version\s+[^\n(]+\s*\(OS build|$)/gi;
  let section;
  // Stop before hotpatch calendar so GA tables are not mixed with calendar prose.
  const gaEnd = body.search(/Windows\s+11\s+hotpatch\s+calendar/i);
  const gaBody = gaEnd >= 0 ? body.slice(0, gaEnd) : body;
  while ((section = sectionRe.exec(gaBody))) {
    const sectionMajor = section[1];
    const rowRe =
      /\|\s*[^\n]*?\|\s*(\d{4}-\d{2})\s+(B|D|OOB|C)\s*\|\s*(\d{4}-\d{2}-\d{2})\s*\|\s*(\d{5})\.(\d+)\s*\|\s*(KB\d+)?/gi;
    let row;
    while ((row = rowRe.exec(section[2]))) {
      upsert(row[4] || sectionMajor, Number(row[5]), {
        date: row[3],
        kb: row[6] || "",
        kind: row[2],
        source: "release-health",
      });
    }
  }

  const hpStart = body.search(/Windows\s+11\s+hotpatch\s+calendar/i);
  if (hpStart >= 0) {
    const chunk = body.slice(hpStart);
    const hpSectionRe =
      /Version\s+[^\n(]+?\s*\(OS build\s+(\d{5})\)([\s\S]*?)(?=Version\s+[^\n(]+\s*\(OS build|$)/gi;
    let hpSection;
    while ((hpSection = hpSectionRe.exec(chunk))) {
      const major = hpSection[1];
      const rowRe =
        /\|\s*[A-Za-z]+\s*\|\s*(\d{4})\.(\d{2})\s+B\s*\|\s*(Hotpatch|Baseline[^|]*)\s*\|\s*(\d{4}-\d{2}-\d{2})?\s*\|\s*(\d{5})\.(\d+)\s*\|\s*(KB\d+)?/gi;
      let row;
      while ((row = rowRe.exec(hpSection[2]))) {
        if (!row[4]) continue;
        const kind = /^Hotpatch/i.test(row[3]) ? "Hotpatch" : "Baseline";
        upsert(row[5] || major, Number(row[6]), {
          date: row[4],
          kb: row[7] || "",
          kind,
          source: "hotpatch-calendar",
        });
      }
    }
  }

  return index;
}

function lookupBuildRelease(buildInfo, baseline) {
  if (!buildInfo || buildInfo.ubr == null) return null;
  const index = (baseline && baseline.releaseIndex) || {};
  return index[releaseKey(buildInfo.major, buildInfo.ubr)] || null;
}

function summarizeBuilds(builds) {
  const dates = Object.values(builds)
    .map((b) => b.patchTuesdayDate || b.latestDate)
    .filter(Boolean)
    .sort();
  const asOf = dates.length ? dates[dates.length - 1] : null;
  return {
    asOf,
    label: asOf ? `Patch Tuesday / latest CU (as of ${asOf})` : "Windows CU baseline",
    builds,
  };
}

async function fetchLearnPage(url) {
  const res = await fetchResilient(url, {
    method: "GET",
    headers: {
      Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
      "User-Agent": "entra-collect/1.1 (+https://github.com/aojald/entra-collect)",
    },
    timeoutMs: 20000,
    retries: 1,
  });
  return res.text();
}

/**
 * Fetch Microsoft's current CU map. Never throws — returns fallback on failure.
 */
async function resolvePatchBaseline(opts = {}) {
  const fetchPage = opts.fetchPage || fetchLearnPage;
  const urls = opts.urls || RELEASE_HEALTH_URLS;
  const merged = {};
  const releaseIndex = {};
  const errors = [];
  for (const url of urls) {
    try {
      const text = await fetchPage(url);
      const parsed = parseReleaseHealthText(text);
      Object.assign(merged, parsed);
      Object.assign(releaseIndex, parseBuildReleaseIndex(text));
    } catch (e) {
      errors.push(`${url}: ${String(e.message || e).split("\n")[0].slice(0, 160)}`);
    }
  }
  if (Object.keys(merged).length) {
    const sum = summarizeBuilds(merged);
    const ageDays = sum.asOf
      ? Math.floor((Date.now() - Date.parse(sum.asOf)) / 86400000)
      : null;
    return {
      ...sum,
      releaseIndex,
      source: "microsoft-learn",
      stale: ageDays != null && ageDays > 45,
      ageDays,
      errors,
    };
  }
  const ageDays = Math.floor(
    (Date.now() - Date.parse(FALLBACK_PATCH_TUESDAY.asOf)) / 86400000
  );
  return {
    ...FALLBACK_PATCH_TUESDAY,
    releaseIndex: {},
    source: "fallback",
    stale: true,
    ageDays: Number.isFinite(ageDays) ? ageDays : null,
    errors: errors.length ? errors : ["no release-health tables parsed"],
  };
}

function parseOsBuild(osVersionBuild) {
  const s = String(osVersionBuild || "").trim();
  const full = s.match(/(?:10\.0\.)?(\d{5})\.(\d+)/);
  if (full) return { major: full[1], ubr: Number(full[2]), raw: s };
  const majorOnly = s.match(/(?:^|[^\d])(?:10\.0\.)?(\d{5})(?:\s|$)/) || s.match(/^(\d{5})$/);
  if (majorOnly) return { major: majorOnly[1], ubr: null, raw: s, incomplete: true };
  return null;
}

function patchStatus(buildInfo, baseline) {
  const builds = (baseline && baseline.builds) || {};
  if (!buildInfo) return { status: "Unknown", product: "?", kbExpected: "?", lagUbr: null };
  const ref = builds[buildInfo.major];
  if (!ref) {
    const maj = Number(buildInfo.major);
    // 20xxx below Win11 (22000) are Server SKUs (e.g. 20348 = Server 2022), not Win10 clients.
    if (Number.isFinite(maj) && maj >= 20000 && maj < 22000) {
      return {
        status: "WindowsServer_BuildFamily",
        product: `Windows Server build ${buildInfo.major}`,
        kbExpected: "?",
        lagUbr: null,
      };
    }
    if (maj >= 19041 && maj <= 19045) {
      return {
        status: "Windows10_UnsupportedBuildMap",
        product: `Windows 10 build ${buildInfo.major}`,
        kbExpected: (builds["19045"] && builds["19045"].kb) || "?",
        lagUbr: null,
      };
    }
    return { status: "UnknownBuildFamily", product: `Build ${buildInfo.major}`, kbExpected: "?", lagUbr: null };
  }
  if (buildInfo.ubr == null) {
    return { status: "Unknown", product: ref.product, kbExpected: ref.kb, lagUbr: null };
  }
  const currentUbr = ref.oobUbr || ref.minUbr;
  if (buildInfo.ubr >= currentUbr) {
    return { status: "CurrentOrNewer", product: ref.product, kbExpected: ref.oobKb || ref.kb, lagUbr: 0 };
  }
  if (buildInfo.ubr >= ref.minUbr) {
    return {
      status: ref.oobUbr ? "PatchTuesdayOK_OOBPending" : "Current",
      product: ref.product,
      kbExpected: ref.kb,
      lagUbr: ref.oobUbr ? ref.oobUbr - buildInfo.ubr : 0,
    };
  }
  // Same-month Hotpatch track (Autopatch): security-current even when UBR < classic CU.
  if (
    ref.hotpatchKind === "Hotpatch" &&
    ref.hotpatchUbr != null &&
    buildInfo.ubr >= Number(ref.hotpatchUbr)
  ) {
    return {
      status: "HotpatchCurrent",
      product: ref.product,
      kbExpected: ref.hotpatchKb || ref.kb,
      lagUbr: 0,
      lagUbrVsClassic: ref.minUbr - buildInfo.ubr,
      classicKb: ref.kb,
    };
  }
  return {
    status: "BehindPatchTuesday",
    product: ref.product,
    kbExpected: ref.kb,
    lagUbr: ref.minUbr - buildInfo.ubr,
  };
}

module.exports = {
  RELEASE_HEALTH_URLS,
  FALLBACK_PATCH_TUESDAY,
  parseReleaseHealthText,
  parseHotpatchCalendar,
  parseBuildReleaseIndex,
  mergeHotpatchIntoBuilds,
  lookupBuildRelease,
  htmlToText,
  resolvePatchBaseline,
  parseOsBuild,
  patchStatus,
};

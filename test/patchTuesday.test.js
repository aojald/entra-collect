const test = require("node:test");
const assert = require("node:assert");
const {
  parseReleaseHealthText,
  parseHotpatchCalendar,
  parseBuildReleaseIndex,
  lookupBuildRelease,
  parseOsBuild,
  patchStatus,
  resolvePatchBaseline,
  FALLBACK_PATCH_TUESDAY,
} = require("../lib/patchTuesday");

const SAMPLE = `
Version 25H2 (OS build 26200)

| Servicing option | Update type | Availability date | Build | KB article |
| --- | --- | --- | --- | --- |
| General Availability Channel | 2026-09 OOB | 2026-09-14 | 26200.9457 | KB5129195 |
| General Availability Channel | 2026-09 B | 2026-09-08 | 26200.9445 | KB5124008 |
| General Availability Channel | 2026-08 B | 2026-08-11 | 26200.9168 | KB5121003 |

Version 24H2 (OS build 26100)

| Servicing option | Update type | Availability date | Build | KB article |
| --- | --- | --- | --- | --- |
| LTSC • General Availability Channel | 2026-09 OOB | 2026-09-14 | 26100.9457 | KB5129195 |
| LTSC • General Availability Channel | 2026-09 B | 2026-09-08 | 26100.9445 | KB5124008 |
`;

const SAMPLE_WITH_HOTPATCH = `
Version 24H2 (OS build 26100)

| Servicing option | Update type | Availability date | Build | KB article |
| --- | --- | --- | --- | --- |
| LTSC • General Availability Channel | 2026-11 B | 2026-11-10 | 26100.9974 | KB5132061 |
| LTSC • General Availability Channel | 2026-10 B | 2026-10-13 | 26100.9711 | KB5127648 |

## Windows 11 hotpatch calendar

Version 24H2 (OS build 26100)
Calendar year 2026

| Month | Update type | Type | Availability date | Build | KB article |
| --- | --- | --- | --- | --- | --- |
| October | 2026.10 B | Baseline (Restart) | 2026-10-13 | 26100.9711 | KB5127648 |
| November | 2026.11 B | Hotpatch | 2026-11-10 | 26100.9911 | KB5132043 |
| December | 2026.12 B | Hotpatch | | | |
`;

test("parses Learn release-health history: B is Patch Tuesday, OOB is newer", () => {
  const builds = parseReleaseHealthText(SAMPLE);
  assert.equal(builds["26200"].minUbr, 9445);
  assert.equal(builds["26200"].kb, "KB5124008");
  assert.equal(builds["26200"].oobUbr, 9457);
  assert.equal(builds["26100"].minUbr, 9445);
  assert.equal(builds["26100"].patchTuesdayDate, "2026-09-08");
});

test("parseOsBuild accepts full, dotted, or major-only strings", () => {
  assert.deepEqual(parseOsBuild("10.0.26100.9106").ubr, 9106);
  assert.equal(parseOsBuild("26100.9106").major, "26100");
  assert.equal(parseOsBuild("26100").ubr, null);
  assert.equal(parseOsBuild("26100").incomplete, true);
});

test("a July UBR is behind the September Learn baseline", () => {
  const builds = parseReleaseHealthText(SAMPLE);
  const baseline = { builds };
  const behind = patchStatus({ major: "26100", ubr: 8875 }, baseline);
  assert.equal(behind.status, "BehindPatchTuesday");
  assert.ok(behind.lagUbr > 0);
  const current = patchStatus({ major: "26100", ubr: 9457 }, baseline);
  assert.equal(current.status, "CurrentOrNewer");
  const oobPending = patchStatus({ major: "26100", ubr: 9445 }, baseline);
  assert.equal(oobPending.status, "PatchTuesdayOK_OOBPending");
});

test("resolvePatchBaseline uses Learn data when fetch works, else fallback", async () => {
  const live = await resolvePatchBaseline({
    urls: ["https://example.invalid/win11"],
    fetchPage: async () => SAMPLE,
  });
  assert.equal(live.source, "microsoft-learn");
  assert.equal(live.builds["26100"].minUbr, 9445);

  const offline = await resolvePatchBaseline({
    urls: ["https://example.invalid/win11"],
    fetchPage: async () => {
      throw new Error("network down");
    },
  });
  assert.equal(offline.source, "fallback");
  assert.equal(offline.asOf, FALLBACK_PATCH_TUESDAY.asOf);
  assert.equal(offline.stale, true);
});

test("hotpatch calendar parses newest Hotpatch UBR per build major", () => {
  const hp = parseHotpatchCalendar(SAMPLE_WITH_HOTPATCH);
  assert.equal(hp["26100"].hotpatchUbr, 9911);
  assert.equal(hp["26100"].hotpatchKb, "KB5132043");
  assert.equal(hp["26100"].hotpatchKind, "Hotpatch");
});

test("November hotpatch UBR is security-current, not BehindPatchTuesday", () => {
  const builds = parseReleaseHealthText(SAMPLE_WITH_HOTPATCH);
  assert.equal(builds["26100"].minUbr, 9974);
  assert.equal(builds["26100"].hotpatchUbr, 9911);
  const baseline = { builds };
  const hot = patchStatus({ major: "26100", ubr: 9911 }, baseline);
  assert.equal(hot.status, "HotpatchCurrent");
  assert.equal(hot.kbExpected, "KB5132043");
  assert.equal(hot.lagUbr, 0);
  assert.equal(hot.lagUbrVsClassic, 63);
  const classic = patchStatus({ major: "26100", ubr: 9974 }, baseline);
  assert.equal(classic.status, "CurrentOrNewer");
  const old = patchStatus({ major: "26100", ubr: 9711 }, baseline);
  assert.equal(old.status, "BehindPatchTuesday");
});

test("build release index maps a reported UBR to Microsoft publish date", () => {
  const index = parseBuildReleaseIndex(SAMPLE_WITH_HOTPATCH);
  assert.equal(index["26100.9711"].date, "2026-10-13");
  assert.equal(index["26100.9711"].kb, "KB5127648");
  assert.equal(index["26100.9911"].date, "2026-11-10");
  assert.equal(index["26100.9911"].kind, "Hotpatch");
  const hit = lookupBuildRelease(
    { major: "26100", ubr: 9711 },
    { releaseIndex: index }
  );
  assert.equal(hit.date, "2026-10-13");
});

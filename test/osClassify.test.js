const test = require("node:test");
const assert = require("node:assert");
const {
  isWindowsServer,
  isWindows10,
  isWindows11,
  applySameNameSupersession,
  applyProcessActivityFilter,
  finalizeWin10Disposition,
  kqlDeviceIdInList,
} = require("../lib/osClassify");
const { patchStatus } = require("../lib/patchTuesday");

test("isWindows10 excludes Server SKUs even when NT build looks like 10.0", () => {
  assert.equal(isWindowsServer("WindowsServer2022"), true);
  assert.equal(isWindows10("WindowsServer2022", "10.0 20348"), false);
  assert.equal(isWindows10("WindowsServer2019", "10.0 17763"), false);
  assert.equal(isWindows11("WindowsServer2022", "10.0 20348"), false);
});

test("isWindows10 keeps real client rows (explicit platform + GA builds)", () => {
  assert.equal(isWindows10("Windows10", "10.0 18363"), true);
  assert.equal(isWindows10("Windows10", "10.0 19045"), true);
  assert.equal(isWindows10("Windows", "10.0.19045.3803"), true);
  assert.equal(isWindows10("Windows11", "10.0 26100"), false);
  assert.equal(isWindows11("Windows11", "10.0 26100"), true);
});

test("isWindows10 no longer treats Server 2022 build 20348 as a client via heuristic", () => {
  // Previous bug: major >= 19041 && major < 22000 → true for 20348.
  assert.equal(isWindows10("Windows", "10.0 20348"), false);
  assert.equal(isWindows10("", "10.0.20348.5870"), false);
});

test("patchStatus labels 20xxx server builds as Windows Server, not Win10", () => {
  const s = patchStatus({ major: "20348", ubr: 5870 }, { builds: {} });
  assert.equal(s.status, "WindowsServer_BuildFamily");
  assert.match(s.product, /Server/i);
});

test("same DeviceName with Win10 then Win11 marks the old sensor superseded", () => {
  const rows = [
    {
      DeviceId: "aaa111aaa111aaa111aaa111aaa111aaa111aaa1",
      DeviceName: "icp-5cg6042f4k",
      OSPlatform: "Windows10",
      IsWindows10: true,
      IsWindows11: false,
      BuildMajor: "18363",
      UBR: "",
    },
    {
      DeviceId: "bbb222bbb222bbb222bbb222bbb222bbb222bbb2",
      DeviceName: "icp-5cg6042f4k",
      OSPlatform: "Windows11",
      IsWindows10: false,
      IsWindows11: true,
      BuildMajor: "26100",
      UBR: "9911",
    },
  ];
  applySameNameSupersession(rows);
  assert.equal(rows[0].Win10Disposition, "SupersededSameName");
  assert.equal(rows[0].SupersededByDeviceId, rows[1].DeviceId);
  assert.equal(rows[1].Win10Disposition || "", "");
});

test("process-activity filter dismisses DeviceInfo-only Win10 shells", () => {
  const rows = [
    {
      DeviceId: "ccc333ccc333ccc333ccc333ccc333ccc333ccc3",
      DeviceName: "desktop-ghost",
      IsWindows10: true,
      IsWindows11: false,
      BuildMajor: "18363",
    },
    {
      DeviceId: "ddd444ddd444ddd444ddd444ddd444ddd444ddd4",
      DeviceName: "laptop-live",
      IsWindows10: true,
      IsWindows11: false,
      BuildMajor: "19045",
    },
  ];
  const byId = new Map([
    ["ddd444ddd444ddd444ddd444ddd444ddd444ddd4", { count: 120, last: "2026-11-30T10:00:00Z" }],
  ]);
  applyProcessActivityFilter(rows, byId, { lookbackDays: 14 });
  const { active, dismissed } = finalizeWin10Disposition(rows);
  assert.equal(active.length, 1);
  assert.equal(active[0].DeviceName, "laptop-live");
  assert.equal(dismissed.length, 1);
  assert.equal(dismissed[0].Win10Disposition, "NoRecentProcessActivity");
});

test("kqlDeviceIdInList only emits hex Defender device ids", () => {
  const list = kqlDeviceIdInList([
    { DeviceId: "06b69c4adfaf7c0eb8978a2f9b7ac4926cfb9f6c" },
    { DeviceId: "not-a-device-id" },
    { DeviceId: "06b69c4adfaf7c0eb8978a2f9b7ac4926cfb9f6c" },
  ]);
  assert.equal(list, `"06b69c4adfaf7c0eb8978a2f9b7ac4926cfb9f6c"`);
});

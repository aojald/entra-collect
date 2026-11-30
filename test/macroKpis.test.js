const test = require("node:test");
const assert = require("node:assert");
const { buildMacroKpis, evaluateTone, KPI_DEFS } = require("../lib/macroKpis");

test("KPI catalog has stable ids and sections", () => {
  assert.ok(KPI_DEFS.length >= 40);
  for (const d of KPI_DEFS) {
    assert.ok(d.id && d.group && d.label && d.section && typeof d.resolve === "function");
  }
  const ids = new Set(KPI_DEFS.map((d) => d.id));
  assert.ok(ids.has("signin.deviceCodeUsers"));
  assert.ok(ids.has("endpoints.rmmSuspicious"));
  assert.ok(ids.has("endpoints.genAiDevices"));
});

test("buildMacroKpis resolves identity + privileged tiles", () => {
  const pack = buildMacroKpis({
    summary: {
      userCount: 100,
      memberCount: 80,
      memberEnabled: 70,
      guestCount: 20,
      guestEnabled: 18,
      inactiveDays: 90,
      privilegedHighValueUsers: 7,
      privilegedHighValueServiceUsers: 2,
      caTotal: 38,
      caEnforced: 34,
      caReportOnly: 4,
      behindPatchTuesdayCount: 3,
    },
    inactiveRows: [
      { UserType: "Member", LastAny: "Never", DaysSinceAny: "Never" },
      { UserType: "Member", LastAny: "2026-01-01T00:00:00Z", DaysSinceAny: "200" },
      { UserType: "Guest", LastAny: "Never", DaysSinceAny: "Never" },
    ],
    privHygieneRows: [
      { UPN: "adm@x.com", DisplayName: "Admin", MfaRegistered: "true", AccountEnabled: "true" },
      { UPN: "svc-bot@x.com", DisplayName: "Bot Service", MfaRegistered: "false", AccountEnabled: "true" },
      { UPN: "nomfa@x.com", DisplayName: "No MFA", MfaRegistered: "false", AccountEnabled: "true" },
    ],
    passkeyRows: [{ UPN: "adm@x.com" }],
    devicesPerUserRows: [{ Total: 3 }, { Total: 1 }, { Total: 8 }],
    deviceInventoryRows: [
      { DisplayName: "ICP-ABC", OS: "Windows", Managed: "true", Compliant: "true", LastSeen: "2026-11-01T00:00:00Z" },
      { DisplayName: "iPhone", OS: "IPhone", Managed: "true", Compliant: "false", LastSeen: "2026-11-01T00:00:00Z" },
      { DisplayName: "Ghost", OS: "Windows", Managed: "false", Compliant: "", LastSeen: "2026-11-20T00:00:00Z" },
    ],
    caAuditRows: [{ GrantControls: "mfa" }, { GrantControls: "block" }, { GrantControls: "requireCompliantDevice" }],
    dangerousSpnRows: [
      { PrincipalId: "sp1", SPNDisplayName: "App1" },
      { PrincipalId: "sp2", SPNDisplayName: "App2" },
    ],
    spnSignInRows: [{ ServicePrincipalId: "sp1" }],
    spnCredentialRows: [{ ServicePrincipalId: "sp1" }, { ServicePrincipalId: "sp9" }],
  });

  const by = Object.fromEntries(pack.kpis.map((k) => [k.id, k]));
  assert.equal(by["users.total"].value, 100);
  assert.equal(by["users.disabledMembers"].value, 10);
  assert.equal(by["inactive.members.never"].value, 1);
  assert.equal(by["priv.humans"].value, 7);
  assert.equal(by["priv.humansPlusTech"].value, 9);
  assert.equal(by["priv.noMfa"].value, 1); // nomfa only (svc excluded)
  assert.equal(by["devices.users3plus"].value, 2);
  assert.equal(by["devices.intune"].value, 2);
  assert.equal(by["devices.icpIntune"].value, 1);
  assert.equal(by["apps.sensitive"].value, 2);
  assert.equal(by["apps.sensitiveUnused"].value, 1);
  assert.equal(by["endpoints.behindPatch"].value, 3);
  assert.ok(pack.alertCandidates.length >= 1);
});

test("evaluateTone uses relative percent when configured", () => {
  const def = {
    higherIsWorse: true,
    useRelative: true,
    denom: "users.total",
    warnAt: 999,
    dangerAt: 9999,
    warnPct: 10,
    dangerPct: 20,
  };
  assert.equal(evaluateTone(def, 25, { "users.total": 100 }, {}), "danger");
  assert.equal(evaluateTone(def, 5, { "users.total": 100 }, {}), "success");
});

test("drift delta is computed from previous snapshot", () => {
  const pack = buildMacroKpis(
    { summary: { userCount: 110, memberEnabled: 70, guestCount: 0, privilegedHighValueUsers: 7 } },
    {
      previous: {
        kpis: [{ id: "users.total", value: 100 }],
      },
    }
  );
  const total = pack.kpis.find((k) => k.id === "users.total");
  assert.equal(total.delta, 10);
});

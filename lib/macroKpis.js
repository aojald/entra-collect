/**
 * Security Ops macro KPIs — declarative catalog + threshold + drift.
 *
 * Purpose: a phone-friendly pulse of Entra / M365 control-plane health.
 * Each KPI is a small card: value, tone, click → deep-dive tab.
 * Snapshots (`00_Macro_KPIs.json`) enable drift vs a previous run.
 *
 * Later hooks (alerts / automation) can filter `tone === "danger"|"warn"`.
 */

/** @typedef {'info'|'success'|'warn'|'danger'|'unknown'} KpiTone */

/**
 * Default threshold profile. Per-KPI overrides win.
 * Relative rules use `denom` (another KPI id or summary path) when set.
 */
const DEFAULT_THRESHOLDS = {
  // Absolute counts (higher = worse) unless overridden.
  warnAt: 1,
  dangerAt: 10,
  // Relative (% of denom) — used when kpi.useRelative !== false and denom resolves.
  warnPct: 5,
  dangerPct: 15,
};

/**
 * @typedef {object} KpiDef
 * @property {string} id
 * @property {string} group
 * @property {string} label
 * @property {string} [hint]
 * @property {string} section  report tab id
 * @property {boolean} [informational]  always info tone (inventory, not risk)
 * @property {boolean} [higherIsWorse]
 * @property {string} [denom]  kpi id or summary.* path for relative %
 * @property {boolean} [useRelative]
 * @property {number} [warnAt]
 * @property {number} [dangerAt]
 * @property {number} [warnPct]
 * @property {number} [dangerPct]
 * @property {(ctx:object)=>number|null} resolve
 */

/** @type {KpiDef[]} */
const KPI_DEFS = [
  // ── Identity ──────────────────────────────────────────────────────────
  {
    id: "users.total",
    group: "Identity",
    label: "Total users",
    hint: "Members + guests",
    section: "users",
    informational: true,
    resolve: (c) => num(c.summary.userCount),
  },
  {
    id: "users.activeMembers",
    group: "Identity",
    label: "Active members",
    hint: "Enabled · userType=Member",
    section: "users",
    informational: true,
    resolve: (c) => num(c.summary.memberEnabled),
  },
  {
    id: "users.disabledMembers",
    group: "Identity",
    label: "Disabled members",
    section: "users",
    higherIsWorse: true,
    warnAt: 20,
    dangerAt: 100,
    useRelative: true,
    denom: "users.total",
    warnPct: 10,
    dangerPct: 30,
    resolve: (c) => {
      const t = num(c.summary.memberCount);
      const e = num(c.summary.memberEnabled);
      if (t == null || e == null) return null;
      return Math.max(0, t - e);
    },
  },
  {
    id: "guests.total",
    group: "Identity",
    label: "Guest users",
    section: "users",
    informational: true,
    resolve: (c) => num(c.summary.guestCount),
  },
  {
    id: "guests.disabled",
    group: "Identity",
    label: "Disabled guests",
    section: "users",
    informational: true,
    resolve: (c) => {
      const t = num(c.summary.guestCount);
      const e = num(c.summary.guestEnabled);
      if (t == null || e == null) return null;
      return Math.max(0, t - e);
    },
  },
  {
    id: "inactive.all.dated",
    group: "Identity",
    label: "Inactive (known last seen)",
    hint: (c) => `Members + guests · >${c.summary.inactiveDays || 90}d`,
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.total",
    warnPct: 10,
    dangerPct: 25,
    warnAt: 25,
    dangerAt: 100,
    resolve: (c) => c.inactive?.datedAll ?? null,
  },
  {
    id: "inactive.members.dated",
    group: "Identity",
    label: "Inactive members (dated)",
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.activeMembers",
    warnPct: 5,
    dangerPct: 15,
    resolve: (c) => c.inactive?.datedMembers ?? null,
  },
  {
    id: "inactive.guests.dated",
    group: "Identity",
    label: "Inactive guests (dated)",
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "guests.total",
    warnPct: 20,
    dangerPct: 40,
    resolve: (c) => c.inactive?.datedGuests ?? null,
  },
  {
    id: "inactive.all.never",
    group: "Identity",
    label: "Inactive (never signed in)",
    hint: "Members + guests · no signInActivity",
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.total",
    warnPct: 10,
    dangerPct: 25,
    resolve: (c) => c.inactive?.neverAll ?? null,
  },
  {
    id: "inactive.members.never",
    group: "Identity",
    label: "Members never signed in",
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.activeMembers",
    warnPct: 5,
    dangerPct: 15,
    resolve: (c) => c.inactive?.neverMembers ?? null,
  },
  {
    id: "inactive.guests.never",
    group: "Identity",
    label: "Guests never signed in",
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "guests.total",
    warnPct: 15,
    dangerPct: 35,
    resolve: (c) => c.inactive?.neverGuests ?? null,
  },

  // ── Privileged ────────────────────────────────────────────────────────
  {
    id: "priv.humans",
    group: "Privileged",
    label: "Privileged humans",
    hint: "Control-plane roles · excl. Reader-only & svc-*",
    section: "privileged",
    higherIsWorse: true,
    warnAt: 8,
    dangerAt: 20,
    resolve: (c) => num(c.summary.privilegedHighValueUsers),
  },
  {
    id: "priv.humansPlusTech",
    group: "Privileged",
    label: "Privileged humans + tech",
    hint: "Admins + svc-* user objects",
    section: "privileged",
    higherIsWorse: true,
    warnAt: 10,
    dangerAt: 25,
    resolve: (c) => {
      const h = num(c.summary.privilegedHighValueUsers) || 0;
      const t = num(c.summary.privilegedHighValueServiceUsers) || 0;
      if (c.summary.privilegedHighValueUsers == null) return null;
      return h + t;
    },
  },
  {
    id: "priv.noMfa",
    group: "Privileged",
    label: "Privileged without MFA",
    section: "privileged",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 1,
    resolve: (c) => c.priv?.withoutMfa ?? null,
  },
  {
    id: "priv.noPhish",
    group: "Privileged",
    label: "Privileged without phishing-resistant",
    hint: "No passkey / FIDO / WHfB / CBA",
    section: "privileged",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 3,
    resolve: (c) => c.priv?.withoutPhish ?? null,
  },

  // ── Devices ───────────────────────────────────────────────────────────
  {
    id: "devices.users3plus",
    group: "Devices",
    label: "Users with 3+ devices",
    section: "devices",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.activeMembers",
    warnPct: 15,
    dangerPct: 35,
    resolve: (c) => c.devices?.users3plus ?? null,
  },
  {
    id: "devices.intune",
    group: "Devices",
    label: "Intune-enrolled devices",
    hint: "Entra isManaged=true",
    section: "devices",
    informational: true,
    resolve: (c) => c.devices?.managed ?? null,
  },
  {
    id: "devices.icpIntune",
    group: "Devices",
    label: "ICP-* in Intune",
    section: "devices",
    informational: true,
    resolve: (c) => c.devices?.icpManaged ?? null,
  },
  {
    id: "devices.iosIntune",
    group: "Devices",
    label: "iOS in Intune",
    section: "devices",
    informational: true,
    resolve: (c) => c.devices?.iosManaged ?? null,
  },
  {
    id: "devices.winNonCompliant",
    group: "Devices",
    label: "Non-compliant Windows",
    section: "devices",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 10,
    resolve: (c) => c.devices?.winNonCompliant ?? null,
  },
  {
    id: "devices.usedNotIntune",
    group: "Devices",
    label: "Used but not in Intune",
    hint: "Seen ≤90d · isManaged=false",
    section: "devices",
    higherIsWorse: true,
    warnAt: 5,
    dangerAt: 25,
    resolve: (c) => c.devices?.usedUnmanaged ?? null,
  },
  {
    id: "devices.iosNonCompliant",
    group: "Devices",
    label: "Non-compliant iOS",
    section: "devices",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 15,
    resolve: (c) => c.devices?.iosNonCompliant ?? null,
  },
  {
    id: "devices.staleJoined",
    group: "Devices",
    label: "Stale joined devices",
    hint: (c) => `No sign-in >${c.summary.deviceStaleMonths || 3}m · join/hybrid`,
    section: "devices",
    higherIsWorse: true,
    warnAt: 5,
    dangerAt: 25,
    resolve: (c) => num(c.summary.devicesStaleJoinedOrHybrid),
  },
  {
    id: "devices.registeredOnly",
    group: "Devices",
    label: "Registered-only devices",
    hint: "Workplace join · often BYOD / stale phones",
    section: "devices",
    higherIsWorse: true,
    warnAt: 50,
    dangerAt: 200,
    resolve: (c) => num(c.summary.devicesRegisteredOnly),
  },
  {
    id: "devices.joinMfaOff",
    group: "Devices",
    label: "Device join MFA required?",
    hint: "deviceRegistrationPolicy MFA",
    section: "devices",
    format: "requiredFlag", // 0 = Yes (required), 1 = No
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 1,
    // 1 = MFA not required (bad), 0 = required/OK, null = unknown
    resolve: (c) => {
      const v = String(c.summary.deviceJoinOrRegisterMfa || "");
      if (!v) return null;
      return /notRequired|disabled|none|^false$/i.test(v) ? 1 : 0;
    },
  },

  // ── Sign-in risk (decision: kill legacy paths / confirm CA) ───────────
  {
    id: "signin.deviceCodeUsers",
    group: "Sign-in risk",
    label: "Device-code users",
    hint: (c) => {
      const w = summaryDay(c.summary, "deviceCodeUsers");
      return `Successful device-code sign-ins · ${w.days}d (should be 0 if CA blocks)`;
    },
    section: "identity",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 1,
    resolve: (c) => summaryDay(c.summary, "deviceCodeUsers").value,
  },
  {
    id: "signin.legacyAuthUsers",
    group: "Sign-in risk",
    label: "Legacy auth users",
    hint: (c) => {
      const w = summaryDay(c.summary, "legacyAuthUsers");
      return `Basic auth / legacy clients · ${w.days}d`;
    },
    section: "identity",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 5,
    resolve: (c) => summaryDay(c.summary, "legacyAuthUsers").value,
  },
  {
    id: "signin.singleFactorUsers",
    group: "Sign-in risk",
    label: "Single-factor success users",
    hint: (c) => {
      const w = summaryDay(c.summary, "singleFactorUsers");
      return `Password-only successes · ${w.days}d`;
    },
    section: "identity",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.activeMembers",
    warnPct: 5,
    dangerPct: 20,
    warnAt: 10,
    dangerAt: 50,
    resolve: (c) => summaryDay(c.summary, "singleFactorUsers").value,
  },
  {
    id: "signin.riskyUsers",
    group: "Sign-in risk",
    label: "Users at risk",
    hint: "Identity Protection riskState=atRisk",
    section: "identity",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 5,
    resolve: (c) => num(c.summary.riskyUsersAtRisk),
  },
  {
    id: "signin.failedIpClusters",
    group: "Sign-in risk",
    label: "Failed sign-in IP clusters",
    hint: (c) => {
      const w = summaryDay(c.summary, "failedSignInIpClusters");
      return `Spray / brute clusters · ${w.days}d`;
    },
    section: "identity",
    higherIsWorse: true,
    warnAt: 10,
    dangerAt: 40,
    resolve: (c) => summaryDay(c.summary, "failedSignInIpClusters").value,
  },
  {
    id: "signin.membersNoMfa",
    group: "Sign-in risk",
    label: "Members without MFA method",
    hint: "Human-ish members in registration report",
    section: "users",
    higherIsWorse: true,
    useRelative: true,
    denom: "users.activeMembers",
    warnPct: 5,
    dangerPct: 15,
    warnAt: 5,
    dangerAt: 25,
    resolve: (c) => num(c.summary.usersWithoutMfaHuman),
  },

  // ── Conditional Access ────────────────────────────────────────────────
  {
    id: "ca.total",
    group: "Conditional Access",
    label: "CA policies total",
    section: "ca",
    informational: true,
    resolve: (c) => num(c.summary.caTotal),
  },
  {
    id: "ca.active",
    group: "Conditional Access",
    label: "CA policies enforced",
    section: "ca",
    informational: true,
    resolve: (c) => num(c.summary.caEnforced),
  },
  {
    id: "ca.audit",
    group: "Conditional Access",
    label: "CA report-only",
    section: "ca",
    higherIsWorse: true,
    warnAt: 3,
    dangerAt: 10,
    resolve: (c) => num(c.summary.caReportOnly),
  },
  {
    id: "ca.mfaOrBlock",
    group: "Conditional Access",
    label: "CA MFA / Block policies",
    section: "ca",
    informational: true,
    resolve: (c) => c.ca?.mfaOrBlock ?? null,
  },
  {
    id: "ca.partnersTrustMfa",
    group: "Conditional Access",
    label: "Partners trusting inbound MFA",
    hint: "Cross-tenant: home-tenant MFA accepted",
    section: "ca",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 3,
    resolve: (c) => num(c.summary.ctaPartnersTrustingMfa),
  },

  // ── Privileged (extra) ────────────────────────────────────────────────
  {
    id: "priv.permanentGA",
    group: "Privileged",
    label: "Permanent Global Admins",
    hint: "Standing GA (not PIM-only)",
    section: "privileged",
    higherIsWorse: true,
    warnAt: 2,
    dangerAt: 5,
    resolve: (c) => num(c.summary.globalAdminPermanent),
  },
  {
    id: "priv.adminsNoMfa",
    group: "Privileged",
    label: "Directory admins without MFA",
    hint: "isAdmin in MFA registration report",
    section: "privileged",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 1,
    resolve: (c) => num(c.summary.adminsWithoutMfa),
  },
  {
    id: "priv.pimEligibleRows",
    group: "Privileged",
    label: "PIM eligible role rows",
    hint: "Eligibility inventory (not unique people)",
    section: "privileged",
    informational: true,
    resolve: (c) => num(c.summary.pimEligibleCount),
  },

  // ── Apps ──────────────────────────────────────────────────────────────
  {
    id: "apps.azure",
    group: "Apps",
    label: "App / SPN inventory",
    hint: "Distinct service principals with credentials exported",
    section: "apps",
    informational: true,
    resolve: (c) => c.apps?.spnInventory ?? null,
  },
  {
    id: "apps.sensitive",
    group: "Apps",
    label: "Apps with sensitive rights",
    section: "apps",
    higherIsWorse: true,
    warnAt: 5,
    dangerAt: 20,
    resolve: (c) => c.apps?.sensitive ?? null,
  },
  {
    id: "apps.sensitiveUnused",
    group: "Apps",
    label: "Sensitive apps unused (90d)",
    section: "apps",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 10,
    resolve: (c) => c.apps?.sensitiveUnused ?? null,
  },
  {
    id: "apps.longLivedSecrets",
    group: "Apps",
    label: "Long-lived SPN secrets",
    hint: "Client secrets valid >2y",
    section: "apps",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 10,
    resolve: (c) => num(c.summary.spSecretsLongLived ?? c.summary.appSecretsLongLived),
  },
  {
    id: "apps.riskyDelegatedGrants",
    group: "Apps",
    label: "Risky delegated grants",
    hint: "All-principals grants with high-risk scopes",
    section: "apps",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 10,
    resolve: (c) => num(c.summary.delegatedGrantsRisky),
  },
  {
    id: "apps.adminTooling",
    group: "Apps",
    label: "Admin tooling apps seen",
    hint: (c) => {
      const w = summaryDay(c.summary, "adminToolingApps");
      return `Graph/PowerShell-style apps · ${w.days}d`;
    },
    section: "apps",
    informational: true,
    resolve: (c) => summaryDay(c.summary, "adminToolingApps").value,
  },

  // ── Endpoints ─────────────────────────────────────────────────────────
  {
    id: "endpoints.behindPatch",
    group: "Endpoints",
    label: "Endpoints behind Patch Tuesday",
    hint: "Windows CU lag vs Learn baseline",
    section: "endpoints",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 10,
    resolve: (c) => num(c.summary.behindPatchTuesdayCount),
  },
  {
    id: "endpoints.rmmFamilies",
    group: "Endpoints",
    label: "RMM tool families",
    hint: "Distinct remote-management families seen",
    section: "endpoints",
    higherIsWorse: true,
    warnAt: 2,
    dangerAt: 5,
    resolve: (c) => num(c.summary.rmmFamilies),
  },
  {
    id: "endpoints.rmmSuspicious",
    group: "Endpoints",
    label: "Suspicious RMM families",
    hint: "Low prevalence / not assumed-legit agents",
    section: "endpoints",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 1,
    resolve: (c) => num(c.summary.rmmSuspiciousFamilies),
  },
  {
    id: "endpoints.genAiDevices",
    group: "Endpoints",
    label: "PCs with GenAI tooling",
    hint: "Devices with AI/assistant software signals",
    section: "endpoints",
    higherIsWorse: true,
    useRelative: true,
    denom: "summary.windowsDeviceCount",
    warnPct: 20,
    dangerPct: 50,
    warnAt: 20,
    dangerAt: 100,
    resolve: (c) => num(c.summary.genAiDevices),
  },
  {
    id: "endpoints.genAiApps",
    group: "Endpoints",
    label: "GenAI app families",
    hint: "Distinct AI products on endpoints",
    section: "endpoints",
    informational: true,
    resolve: (c) => num(c.summary.genAiApps ?? c.summary.aiAgentFamilies),
  },
  {
    id: "endpoints.win10",
    group: "Endpoints",
    label: "Windows 10 devices",
    hint: "EOS risk · migrate / isolate",
    section: "endpoints",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 20,
    resolve: (c) => num(c.summary.windows10Count),
  },

  // ── Posture / exposure ────────────────────────────────────────────────
  {
    id: "posture.attackPathHighFails",
    group: "Posture",
    label: "Attack-path High fails",
    hint: "Checklist gaps scored High",
    section: "attackpath",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 5,
    resolve: (c) => num(c.summary.attackPathHighFails),
  },
  {
    id: "posture.exposureAssets",
    group: "Posture",
    label: "Critical exposure assets",
    hint: "Defender Exposure Graph · VH/High",
    section: "endpoints",
    higherIsWorse: true,
    warnAt: 5,
    dangerAt: 25,
    resolve: (c) => num(c.summary.exposureCriticalAssets),
  },
  {
    id: "posture.securityAlerts",
    group: "Posture",
    label: "Security alerts (30d)",
    hint: "Defender alert groups hunted",
    section: "endpoints",
    higherIsWorse: true,
    warnAt: 20,
    dangerAt: 100,
    resolve: (c) => num(c.summary.securityAlertsHunted),
  },
  {
    id: "posture.guestsCanBeAdded",
    group: "Posture",
    label: "Guests can be added freely?",
    hint: "groups AllowToAddGuests",
    section: "collab",
    format: "yesNo",
    higherIsWorse: true,
    warnAt: 1,
    dangerAt: 1,
    resolve: (c) => {
      const v = c.summary.groupsAllowToAddGuests;
      if (v == null || v === "") return null;
      return v === true || String(v).toLowerCase() === "true" ? 1 : 0;
    },
  },
];

function num(v) {
  if (v == null || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function formatDisplay(def, value) {
  if (value == null || Number.isNaN(Number(value))) return "n/a";
  if (def.format === "yesNo") return Number(value) ? "Yes" : "No";
  // 0 = requirement met / enabled → Yes
  if (def.format === "requiredFlag") return Number(value) === 0 ? "Yes" : "No";
  return String(value);
}

/** Prefer 90d window, then whatever signInDays the collect used. */
function signInWindowDays(summary) {
  const days = Array.isArray(summary && summary.signInDays)
    ? summary.signInDays.map(Number).filter((n) => n > 0)
    : [30, 90];
  if (days.includes(90)) return 90;
  if (days.includes(30)) return 30;
  return days[days.length - 1] || 90;
}

/** Read summary[`prefix${N}d`] with fallback across common windows. */
function summaryDay(summary, prefix) {
  const preferred = signInWindowDays(summary || {});
  const order = [preferred, 90, 30, 7].filter(
    (v, i, a) => a.indexOf(v) === i
  );
  for (const d of order) {
    const key = `${prefix}${d}d`;
    if (summary && summary[key] != null && summary[key] !== "") {
      return { value: num(summary[key]), days: d, key };
    }
  }
  return { value: null, days: preferred, key: `${prefix}${preferred}d` };
}

function truthy(v) {
  return /^(true|1|yes)$/i.test(String(v ?? ""));
}

function isNeverLastSeen(row) {
  const last = String(row.LastAny || row.LastSeen || "").trim().toLowerCase();
  const days = String(row.DaysSinceAny || "").trim().toLowerCase();
  return last === "never" || days === "never" || last === "";
}

function isIosOs(os) {
  const s = String(os || "").toLowerCase();
  return s.includes("iphone") || s.includes("ipad") || s.includes("ios");
}

function isWindowsOs(os) {
  return String(os || "").toLowerCase().includes("windows");
}

function parseIso(s) {
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}

/**
 * Enrich ctx with derived slices from CSV rows already loaded by the report.
 * @param {object} ctx
 */
function enrichMacroContext(ctx) {
  const summary = ctx.summary || {};
  const inactiveRows = ctx.inactiveRows || [];
  const dated = inactiveRows.filter((r) => !isNeverLastSeen(r));
  const never = inactiveRows.filter((r) => isNeverLastSeen(r));
  const isMember = (r) => /^member$/i.test(String(r.UserType || ""));
  const isGuest = (r) => /^guest$/i.test(String(r.UserType || ""));
  ctx.inactive = {
    datedAll: dated.length,
    datedMembers: dated.filter(isMember).length,
    datedGuests: dated.filter(isGuest).length,
    neverAll: never.length,
    neverMembers: never.filter(isMember).length,
    neverGuests: never.filter(isGuest).length,
  };

  const hyg = (ctx.privHygieneRows || []).filter(
    (r) => String(r.AccountEnabled).toLowerCase() !== "false"
  );
  const passkeyUpns = new Set(
    (ctx.passkeyRows || []).map((r) => String(r.UPN || r.userPrincipalName || "").toLowerCase())
  );
  // Human privileged = hygiene rows that are not svc-* and not PrincipalType SP
  const humanHyg = hyg.filter((r) => {
    const upn = String(r.UPN || "").toLowerCase();
    const name = String(r.DisplayName || "");
    if (/^svc[-.]/i.test(upn) || /\bservice\b/i.test(name)) return false;
    return true;
  });
  ctx.priv = {
    withoutMfa: humanHyg.filter((r) => String(r.MfaRegistered).toLowerCase() === "false").length,
    withoutPhish: humanHyg.filter((r) => !passkeyUpns.has(String(r.UPN || "").toLowerCase()))
      .length,
  };

  const perUser = ctx.devicesPerUserRows || [];
  ctx.devices = ctx.devices || {};
  ctx.devices.users3plus = perUser.filter((r) => Number(r.Total) >= 3).length;

  const inv = ctx.deviceInventoryRows || [];
  if (inv.length) {
    const managed = inv.filter((d) => truthy(d.Managed));
    const cut = Date.now() - 90 * 86400000;
    ctx.devices.managed = managed.length;
    ctx.devices.icpManaged = managed.filter((d) =>
      String(d.DisplayName || "").toUpperCase().startsWith("ICP-")
    ).length;
    ctx.devices.iosManaged = managed.filter((d) => isIosOs(d.OS)).length;
    ctx.devices.winNonCompliant = inv.filter(
      (d) => isWindowsOs(d.OS) && String(d.Compliant).toLowerCase() === "false"
    ).length;
    ctx.devices.iosNonCompliant = inv.filter(
      (d) => isIosOs(d.OS) && String(d.Compliant).toLowerCase() === "false"
    ).length;
    ctx.devices.usedUnmanaged = inv.filter((d) => {
      if (truthy(d.Managed)) return false;
      const t = parseIso(d.LastSeen);
      return t != null && t >= cut;
    }).length;
  }

  const caRows = ctx.caAuditRows || [];
  ctx.ca = {
    mfaOrBlock: caRows.filter((r) => {
      const g = String(r.GrantControls || "").toLowerCase();
      return g.includes("mfa") || g.includes("block") || g.includes("phishing");
    }).length,
  };

  const dang = ctx.dangerousSpnRows || [];
  const signIns = ctx.spnSignInRows || [];
  const active = new Set();
  for (const r of signIns) {
    for (const k of ["ServicePrincipalId", "AppId", "App"]) {
      if (r[k]) active.add(String(r[k]).toLowerCase());
    }
  }
  const sensitiveIds = new Set();
  const unused = new Set();
  for (const r of dang) {
    const id = String(r.PrincipalId || "").toLowerCase();
    const name = String(r.SPNDisplayName || "").toLowerCase();
    const key = id || name;
    if (!key) continue;
    sensitiveIds.add(key);
    if (id && !active.has(id) && !active.has(name)) unused.add(key);
  }
  const creds = ctx.spnCredentialRows || [];
  const spnInventory = new Set(
    creds.map((r) => String(r.ServicePrincipalId || r.AppId || "").toLowerCase()).filter(Boolean)
  );
  ctx.apps = {
    sensitive: sensitiveIds.size,
    sensitiveUnused: unused.size,
    spnInventory: spnInventory.size || null,
  };

  ctx.summary = summary;
  return ctx;
}

function resolveDenom(def, values, summary) {
  if (!def.denom) return null;
  if (Object.prototype.hasOwnProperty.call(values, def.denom)) return num(values[def.denom]);
  if (def.denom.startsWith("summary.")) return num(summary[def.denom.slice(8)]);
  return num(summary[def.denom]);
}

/**
 * @param {KpiDef} def
 * @param {number|null} value
 * @param {object} values id→value map for relative denoms
 * @param {object} summary
 * @returns {KpiTone}
 */
function evaluateTone(def, value, values, summary) {
  if (value == null || Number.isNaN(Number(value))) return "unknown";
  if (def.informational) return "info";
  const v = Number(value);
  const higherIsWorse = def.higherIsWorse !== false;

  const warnAt = def.warnAt != null ? def.warnAt : DEFAULT_THRESHOLDS.warnAt;
  const dangerAt = def.dangerAt != null ? def.dangerAt : DEFAULT_THRESHOLDS.dangerAt;
  const warnPct = def.warnPct != null ? def.warnPct : DEFAULT_THRESHOLDS.warnPct;
  const dangerPct = def.dangerPct != null ? def.dangerPct : DEFAULT_THRESHOLDS.dangerPct;

  let toneAbs = "success";
  if (higherIsWorse) {
    if (v >= dangerAt) toneAbs = "danger";
    else if (v >= warnAt) toneAbs = "warn";
  }

  let toneRel = null;
  if (def.useRelative !== false && def.denom) {
    const denom = resolveDenom(def, values, summary);
    if (denom != null && denom > 0) {
      const pct = (v / denom) * 100;
      if (higherIsWorse) {
        if (pct >= dangerPct) toneRel = "danger";
        else if (pct >= warnPct) toneRel = "warn";
        else toneRel = "success";
      }
    }
  }

  // Worst of absolute / relative when both apply.
  const rank = { success: 0, info: 0, warn: 1, danger: 2, unknown: -1 };
  const candidates = [toneAbs, toneRel].filter(Boolean);
  return candidates.sort((a, b) => rank[b] - rank[a])[0] || "success";
}

/**
 * Build the macro KPI snapshot.
 * @param {object} rawCtx  summary + optional CSV row arrays
 * @param {object} [opts]
 * @param {object} [opts.previous] prior 00_Macro_KPIs.json for drift
 * @param {object} [opts.thresholds] reserved for future overrides
 */
function buildMacroKpis(rawCtx, opts = {}) {
  const ctx = enrichMacroContext({ ...rawCtx, summary: { ...(rawCtx.summary || {}) } });
  const previous = (opts.previous && opts.previous.kpis) || null;
  const prevById = new Map(
    Array.isArray(previous) ? previous.map((k) => [k.id, k]) : []
  );

  // First pass: resolve raw values (denoms may reference other KPI ids).
  const values = {};
  for (const def of KPI_DEFS) {
    let v = null;
    try {
      v = def.resolve(ctx);
    } catch {
      v = null;
    }
    values[def.id] = v == null ? null : Number(v);
  }

  const kpis = KPI_DEFS.map((def) => {
    const value = values[def.id];
    const hint =
      typeof def.hint === "function" ? def.hint(ctx) : def.hint || "";
    const tone = evaluateTone(def, value, values, ctx.summary);
    const prev = prevById.get(def.id);
    let delta = null;
    let deltaPct = null;
    if (prev && prev.value != null && value != null) {
      delta = value - Number(prev.value);
      if (Number(prev.value) !== 0) deltaPct = (delta / Number(prev.value)) * 100;
    }
    return {
      id: def.id,
      group: def.group,
      label: def.label,
      hint,
      section: def.section,
      value,
      display: formatDisplay(def, value),
      tone,
      delta,
      deltaPct,
      informational: !!def.informational,
    };
  });

  const groups = [];
  for (const k of kpis) {
    if (!groups.includes(k.group)) groups.push(k.group);
  }

  return {
    generatedAt: new Date().toISOString(),
    inactiveDays: ctx.summary.inactiveDays ?? 90,
    schemaVersion: 1,
    groups,
    kpis,
    alertCandidates: kpis.filter((k) => k.tone === "danger" || k.tone === "warn"),
  };
}

module.exports = {
  KPI_DEFS,
  DEFAULT_THRESHOLDS,
  buildMacroKpis,
  enrichMacroContext,
  evaluateTone,
};

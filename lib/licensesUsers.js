/**
 * Per-user licence inventory from Graph `assignedLicenses` + tenant SKU catalog.
 *
 * `subscribedSkus` (01_Licences.csv) names the SKUs; each user object's
 * `assignedLicenses[].skuId` is enough to say who is licensed. No License
 * Administrator role required — User.Read.All / Directory.Read.All covers it.
 */

/** @param {{SkuId?:string,SkuPartNumber?:string}[]|null|undefined} skuRows */
function buildSkuPartNumberById(skuRows) {
  const map = new Map();
  for (const r of skuRows || []) {
    const id = String(r.SkuId || r.skuId || "")
      .trim()
      .toLowerCase();
    if (!id) continue;
    map.set(id, String(r.SkuPartNumber || r.skuPartNumber || id));
  }
  return map;
}

/**
 * @param {object} user Graph user with assignedLicenses
 * @param {Map<string,string>} skuById
 */
function describeUserLicenses(user, skuById) {
  const raw = Array.isArray(user && user.assignedLicenses) ? user.assignedLicenses : [];
  const ids = [];
  const names = [];
  for (const lic of raw) {
    const id = String((lic && lic.skuId) || "")
      .trim()
      .toLowerCase();
    if (!id) continue;
    ids.push(id);
    names.push((skuById && skuById.get(id)) || id);
  }
  // Stable order for diffs / CSV joins.
  const paired = ids.map((id, i) => ({ id, name: names[i] }));
  paired.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  return {
    LicenseCount: paired.length,
    Licenses: paired.map((p) => p.name).join(" | "),
    SkuIds: paired.map((p) => p.id).join(" | "),
  };
}

/**
 * One CSV row per directory user.
 * @param {object[]} users
 * @param {Map<string,string>} skuById
 */
function buildUserLicenseRows(users, skuById) {
  const rows = [];
  for (const u of users || []) {
    const lic = describeUserLicenses(u, skuById);
    rows.push({
      DisplayName: u.displayName || "",
      UPN: u.userPrincipalName || "",
      UserType: u.userType || "",
      AccountEnabled: typeof u.accountEnabled === "boolean" ? u.accountEnabled : "",
      OnPremSynced: u.onPremisesSyncEnabled === true,
      LicenseCount: lic.LicenseCount,
      Licenses: lic.Licenses,
      SkuIds: lic.SkuIds,
      PrincipalId: u.id || "",
    });
  }
  rows.sort((a, b) =>
    String(a.UserType).localeCompare(String(b.UserType)) ||
    String(a.UPN).localeCompare(String(b.UPN))
  );
  return rows;
}

/** Rollup: how many users hold each SKU (Member vs Guest). */
function rollupLicenseAssignments(licenseRows) {
  const by = new Map();
  for (const r of licenseRows || []) {
    const names = String(r.Licenses || "")
      .split("|")
      .map((s) => s.trim())
      .filter(Boolean);
    const ids = String(r.SkuIds || "")
      .split("|")
      .map((s) => s.trim())
      .filter(Boolean);
    const ut = String(r.UserType || "").toLowerCase();
    const enabled = r.AccountEnabled === true || r.AccountEnabled === "true";
    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      const id = ids[i] || "";
      const key = id || name;
      if (!by.has(key)) {
        by.set(key, {
          SkuPartNumber: name,
          SkuId: id,
          Assignments: 0,
          Members: 0,
          Guests: 0,
          Enabled: 0,
        });
      }
      const row = by.get(key);
      row.Assignments += 1;
      if (ut === "member") row.Members += 1;
      else if (ut === "guest") row.Guests += 1;
      if (enabled) row.Enabled += 1;
    }
  }
  return [...by.values()].sort(
    (a, b) => b.Assignments - a.Assignments || a.SkuPartNumber.localeCompare(b.SkuPartNumber)
  );
}

/**
 * KPIs used by SUMMARY / HTML. "Unlicensed" = LicenseCount === 0.
 * @param {object[]} licenseRows from buildUserLicenseRows
 */
function summarizeUserLicenses(licenseRows) {
  const all = licenseRows || [];
  const members = all.filter((r) => /^member$/i.test(String(r.UserType || "")));
  const guests = all.filter((r) => /^guest$/i.test(String(r.UserType || "")));
  const enabled = (r) => r.AccountEnabled === true || r.AccountEnabled === "true";
  const licensed = (r) => Number(r.LicenseCount) > 0;

  const memberEnabled = members.filter(enabled);
  const memberLicensed = members.filter(licensed);
  const memberUnlicensed = members.filter((r) => !licensed(r));
  const memberEnabledLicensed = memberEnabled.filter(licensed);
  const memberEnabledUnlicensed = memberEnabled.filter((r) => !licensed(r));

  return {
    usersLicensed: all.filter(licensed).length,
    usersUnlicensed: all.filter((r) => !licensed(r)).length,
    memberLicensed: memberLicensed.length,
    memberUnlicensed: memberUnlicensed.length,
    memberEnabledLicensed: memberEnabledLicensed.length,
    memberEnabledUnlicensed: memberEnabledUnlicensed.length,
    guestLicensed: guests.filter(licensed).length,
    guestUnlicensed: guests.filter((r) => !licensed(r)).length,
  };
}

module.exports = {
  buildSkuPartNumberById,
  describeUserLicenses,
  buildUserLicenseRows,
  rollupLicenseAssignments,
  summarizeUserLicenses,
};

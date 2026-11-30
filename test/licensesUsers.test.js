const test = require("node:test");
const assert = require("node:assert");
const {
  buildSkuPartNumberById,
  describeUserLicenses,
  buildUserLicenseRows,
  summarizeUserLicenses,
  rollupLicenseAssignments,
} = require("../lib/licensesUsers");

const E5 = "11111111-1111-1111-1111-111111111111";
const ROOMS = "22222222-2222-2222-2222-222222222222";

test("describeUserLicenses maps skuId via tenant catalog", () => {
  const map = buildSkuPartNumberById([
    { SkuId: E5, SkuPartNumber: "SPE_E5" },
    { SkuId: ROOMS, SkuPartNumber: "Microsoft_Teams_Rooms_Basic" },
  ]);
  const lic = describeUserLicenses(
    { assignedLicenses: [{ skuId: ROOMS }, { skuId: E5 }] },
    map
  );
  assert.equal(lic.LicenseCount, 2);
  assert.equal(lic.Licenses, "Microsoft_Teams_Rooms_Basic | SPE_E5");
});

test("summarizeUserLicenses splits members licensed vs unlicensed", () => {
  const map = buildSkuPartNumberById([{ SkuId: E5, SkuPartNumber: "SPE_E5" }]);
  const rows = buildUserLicenseRows(
    [
      {
        id: "1",
        displayName: "Alice",
        userPrincipalName: "a@x.com",
        userType: "Member",
        accountEnabled: true,
        assignedLicenses: [{ skuId: E5 }],
      },
      {
        id: "2",
        displayName: "Room",
        userPrincipalName: "room@x.com",
        userType: "Member",
        accountEnabled: true,
        assignedLicenses: [],
      },
      {
        id: "3",
        displayName: "Guest",
        userPrincipalName: "g@x.com",
        userType: "Guest",
        accountEnabled: true,
        assignedLicenses: [],
      },
    ],
    map
  );
  const k = summarizeUserLicenses(rows);
  assert.equal(k.memberLicensed, 1);
  assert.equal(k.memberEnabledUnlicensed, 1);
  assert.equal(k.guestUnlicensed, 1);
  const rollup = rollupLicenseAssignments(rows);
  assert.equal(rollup.length, 1);
  assert.equal(rollup[0].SkuPartNumber, "SPE_E5");
  assert.equal(rollup[0].Members, 1);
});

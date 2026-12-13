const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { after, before, test } = require("node:test");
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");
const User = require("../models/User");
const Material = require("../models/Material");

const previousMongoUri = process.env.MONGODB_URI;
const previousSessionSecret = process.env.SESSION_SECRET;
const previousEncryptionKey = process.env.FIELD_ENCRYPTION_KEY;
const testSessionSecret = "phase-eight-session-secret-with-more-than-32-bytes";
const testEncryptionKey = "a1b2c3d4e5f60718".repeat(4);
let mongoServer;
let server;
let baseUrl;

function getSessionCookie(response) {
  const cookie = response.headers
    .getSetCookie()
    .find((header) => header.startsWith("connect.sid="));
  return cookie?.split(";", 1)[0];
}

function getCsrfToken(html) {
  return html.match(/name="_csrf" value="([0-9a-f]{64})"/)?.[1];
}

async function createAccount(role) {
  const email = `${role}-${crypto.randomUUID()}@example.test`;
  const password = "Phase-eight-password";
  const user = await User.create({
    name: `${role} ${crypto.randomUUID()}`,
    email,
    passwordHash: await bcrypt.hash(password, 4),
    role,
  });
  return { user, email, password };
}

async function login(account) {
  const loginPage = await fetch(baseUrl + "/login");
  const csrfToken = getCsrfToken(await loginPage.text());
  const cookie = getSessionCookie(loginPage);
  const response = await fetch(baseUrl + "/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookie,
    },
    body: new URLSearchParams({
      email: account.email,
      password: account.password,
      _csrf: csrfToken,
    }),
    redirect: "manual",
  });
  assert.equal(response.status, 302);
  return getSessionCookie(response);
}

function getStat(html, label) {
  const safeLabel = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = html.match(
    new RegExp(`<span>${safeLabel}<\\/span>\\s*<strong>(\\d+)<\\/strong>`),
  );
  return match ? Number(match[1]) : null;
}

function getListedTitles(html) {
  return [
    ...html.matchAll(/<h2 class="h5 fw-bold mt-1"><a[^>]*>([^<]+)<\/a><\/h2>/g),
  ].map((match) => match[1]);
}

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  const testUri = mongoServer.getUri();
  process.env.MONGODB_URI = testUri;
  process.env.SESSION_SECRET = testSessionSecret;
  process.env.FIELD_ENCRYPTION_KEY = testEncryptionKey;
  await connectToDatabase(testUri);

  const createApp = require("../server");
  server = createApp().listen(0);
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await mongoose.disconnect();
  if (mongoServer) {
    await mongoServer.stop();
  }
  for (const [name, previousValue] of [
    ["MONGODB_URI", previousMongoUri],
    ["SESSION_SECRET", previousSessionSecret],
    ["FIELD_ENCRYPTION_KEY", previousEncryptionKey],
  ]) {
    if (previousValue === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = previousValue;
    }
  }
});

test("dashboard statistics are database-driven and contributor-scoped", async () => {
  const contributor = await createAccount("contributor");
  const otherContributor = await createAccount("contributor");
  const admin = await createAccount("admin");
  const contributorCookie = await login(contributor);
  const adminCookie = await login(admin);

  const statuses = [
    "pending",
    "pending",
    "approved",
    "rejected",
    "revision_requested",
  ];
  await Material.insertMany(
    statuses.map((status, index) => ({
      title: `Statistics material ${index} ${crypto.randomUUID()}`,
      description: "Dashboard statistics fixture.",
      category: "Statistics",
      contributor: contributor.user._id,
      status,
    })),
  );
  await Material.create({
    title: `Other user material ${crypto.randomUUID()}`,
    description: "Must not be counted for this contributor.",
    category: "Statistics",
    contributor: otherContributor.user._id,
    status: "approved",
  });

  const contributorResponse = await fetch(baseUrl + "/dashboard", {
    headers: { Cookie: contributorCookie },
  });
  const contributorHtml = await contributorResponse.text();
  assert.equal(contributorResponse.status, 200);
  assert.equal(getStat(contributorHtml, "Total materials"), statuses.length);
  assert.equal(getStat(contributorHtml, "Pending"), 2);
  assert.equal(getStat(contributorHtml, "Approved"), 1);
  assert.equal(getStat(contributorHtml, "Rejected"), 1);
  assert.equal(getStat(contributorHtml, "Revision requested"), 1);
  assert.equal(getStat(contributorHtml, "Contributors"), null);

  const adminResponse = await fetch(baseUrl + "/admin", {
    headers: { Cookie: adminCookie },
  });
  const adminHtml = await adminResponse.text();
  assert.equal(adminResponse.status, 200);
  assert.equal(
    getStat(adminHtml, "Total materials"),
    await Material.countDocuments(),
  );
  assert.equal(
    getStat(adminHtml, "Contributors"),
    await User.countDocuments({ role: "contributor" }),
  );
});

test("material listing supports safe status filters, sorting, pagination, and empty states", async () => {
  const contributor = await createAccount("contributor");
  const otherContributor = await createAccount("contributor");
  const admin = await createAccount("admin");
  const contributorCookie = await login(contributor);
  const adminCookie = await login(admin);
  const marker = `Phase8-${crypto.randomUUID()}`;
  const materials = [];

  for (let index = 0; index < 12; index += 1) {
    materials.push({
      title: `${marker} Material ${String(index).padStart(2, "0")}`,
      description: `Description ${marker}`,
      category: index % 2 === 0 ? "Phase Eight" : "Other Category",
      contributor: contributor.user._id,
      status: index % 3 === 0 ? "approved" : "pending",
    });
  }
  await Material.insertMany(materials);
  await Material.create({
    title: `${marker} Other Contributor Only`,
    description: "Must stay private from contributors.",
    category: "Phase Eight",
    contributor: otherContributor.user._id,
    status: "pending",
  });

  const rows = await Material.find({ contributor: contributor.user._id })
    .sort({ title: 1 })
    .select("_id title");
  for (let index = 0; index < rows.length; index += 1) {
    await Material.collection.updateOne(
      { _id: rows[index]._id },
      { $set: { createdAt: new Date(Date.UTC(2020, 0, index + 1)) } },
    );
  }

  const oldest = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(marker)}&sort=oldest&page=1`,
    { headers: { Cookie: contributorCookie } },
  );
  const oldestHtml = await oldest.text();
  const oldestTitles = getListedTitles(oldestHtml);
  assert.equal(oldest.status, 200);
  assert.equal(oldestTitles.length, 10);
  assert.match(oldestTitles[0], /Material 00$/);
  assert.match(oldestTitles[9], /Material 09$/);
  assert.match(
    oldestHtml,
    /Showing <strong>1–10<\/strong> of <strong>12<\/strong> materials · Page 1 of 2/,
  );
  assert.doesNotMatch(oldestHtml, /Other Contributor Only/);
  const nextUrl = oldestHtml
    .match(/href="([^"]+)" rel="next"/)?.[1]
    .replaceAll("&amp;", "&");
  assert.ok(nextUrl);
  assert.match(nextUrl, /q=Phase8/);
  assert.match(nextUrl, /sort=oldest/);
  assert.match(nextUrl, /page=2/);

  const secondPage = await fetch(baseUrl + nextUrl, {
    headers: { Cookie: contributorCookie },
  });
  const secondHtml = await secondPage.text();
  assert.match(getListedTitles(secondHtml)[0], /Material 10$/);
  assert.match(getListedTitles(secondHtml)[1], /Material 11$/);
  assert.match(secondHtml, /Page 2 of 2/);

  const newest = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(marker)}&sort=newest&page=1`,
    { headers: { Cookie: contributorCookie } },
  );
  assert.match(getListedTitles(await newest.text())[0], /Material 11$/);

  const invalidParameters = await fetch(
    baseUrl +
      `/materials?q=${encodeURIComponent(marker)}&sort=invalid&page=not-a-number`,
    { headers: { Cookie: contributorCookie } },
  );
  const invalidHtml = await invalidParameters.text();
  assert.match(getListedTitles(invalidHtml)[0], /Material 11$/);
  assert.match(invalidHtml, /Page 1 of 2/);

  const clampedPage = await fetch(
    baseUrl +
      `/materials?q=${encodeURIComponent(marker)}&sort=oldest&page=9999`,
    { headers: { Cookie: contributorCookie } },
  );
  assert.match(await clampedPage.text(), /Page 2 of 2/);

  const adminStatusFilter = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(marker)}&status=approved`,
    { headers: { Cookie: adminCookie } },
  );
  const approvedHtml = await adminStatusFilter.text();
  assert.equal((approvedHtml.match(/text-bg-success/g) || []).length, 4);
  assert.match(approvedHtml, /value="approved" selected/);

  const contributorStatusAttempt = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(marker)}&status=approved`,
    { headers: { Cookie: contributorCookie } },
  );
  const contributorStatusHtml = await contributorStatusAttempt.text();
  assert.equal(
    (contributorStatusHtml.match(/text-bg-warning/g) || []).length,
    7,
  );
  assert.match(contributorStatusHtml, /of <strong>12<\/strong> materials/);
  assert.doesNotMatch(contributorStatusHtml, /id="status"/);

  const emptyResults = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(`${marker}-no-match`)}`,
    { headers: { Cookie: contributorCookie } },
  );
  const emptyHtml = await emptyResults.text();
  assert.match(emptyHtml, /No materials found/);
  assert.match(emptyHtml, /Try changing or clearing the selected filters/);
});

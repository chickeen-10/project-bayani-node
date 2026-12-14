const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { after, before, test } = require("node:test");
const bcrypt = require("bcryptjs");
const signature = require("cookie-signature");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");
const User = require("../models/User");

const previousMongoUri = process.env.MONGODB_URI;
const previousSessionSecret = process.env.SESSION_SECRET;
const previousEncryptionKey = process.env.FIELD_ENCRYPTION_KEY;
const testSessionSecret = "auth-test-session-secret-with-at-least-32-chars";
const testEncryptionKey = "1234567890abcdef".repeat(4);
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

function getSessionId(cookie) {
  const value = decodeURIComponent(cookie.slice("connect.sid=".length));
  return value.match(/^s:([^.]+)\./)?.[1];
}

async function postForm(path, values, cookie) {
  const csrfPage = await fetch(baseUrl + "/login", {
    headers: cookie ? { Cookie: cookie } : {},
  });
  const csrfToken = getCsrfToken(await csrfPage.text());
  const requestCookie = getSessionCookie(csrfPage) || cookie;
  assert.ok(csrfToken, "login page should provide a CSRF token");
  const headers = { "Content-Type": "application/x-www-form-urlencoded" };
  if (requestCookie) {
    headers.Cookie = requestCookie;
  }
  return fetch(baseUrl + path, {
    method: "POST",
    headers,
    body: new URLSearchParams({ ...values, _csrf: csrfToken }),
    redirect: "manual",
  });
}

async function createAccount(
  role,
  email = `${role}-${crypto.randomUUID()}@example.test`,
) {
  const password = "Bayani-test-password-2026";
  const user = await User.create({
    name: `${role} Test User`,
    email,
    passwordHash: await bcrypt.hash(password, 4),
    role,
  });
  return { user, email, password };
}

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  process.env.MONGODB_URI = mongoServer.getUri();
  process.env.SESSION_SECRET = testSessionSecret;
  process.env.FIELD_ENCRYPTION_KEY = testEncryptionKey;
  await connectToDatabase(mongoServer.getUri());

  const createApp = require("../server");
  const app = createApp();
  server = app.listen(0);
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

  if (previousMongoUri === undefined) {
    delete process.env.MONGODB_URI;
  } else {
    process.env.MONGODB_URI = previousMongoUri;
  }
  if (previousSessionSecret === undefined) {
    delete process.env.SESSION_SECRET;
  } else {
    process.env.SESSION_SECRET = previousSessionSecret;
  }
  if (previousEncryptionKey === undefined) {
    delete process.env.FIELD_ENCRYPTION_KEY;
  } else {
    process.env.FIELD_ENCRYPTION_KEY = previousEncryptionKey;
  }
});

test("registration hashes passwords, assigns contributor role, and rejects duplicate email", async () => {
  const email = `new-${crypto.randomUUID()}@example.test`;
  const password = "Bayani-test-password-2026";
  const response = await postForm("/register", {
    name: "New Contributor",
    email,
    password,
    role: "admin",
  });

  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "/login?registered=1");

  const user = await User.findOne({ email }).select("+passwordHash");
  assert.ok(user);
  assert.equal(user.role, "contributor");
  assert.notEqual(user.passwordHash, password);
  assert.equal(await bcrypt.compare(password, user.passwordHash), true);
  assert.equal((await User.findOne({ email })).passwordHash, undefined);

  const duplicate = await postForm("/register", {
    name: "Duplicate User",
    email,
    password,
  });
  assert.equal(duplicate.status, 409);
  assert.match(await duplicate.text(), /already exists/i);
});

test("registration validates fields before creating an account", async () => {
  const beforeCount = await User.countDocuments();
  const response = await postForm("/register", {
    name: "Invalid Account",
    email: "not-an-email",
    password: "short",
  });

  assert.equal(response.status, 400);
  assert.match(await response.text(), /valid email address/i);
  assert.equal(await User.countDocuments(), beforeCount);
});

test("login rejects bad passwords, regenerates sessions, enforces contributor role, and logout destroys the session", async () => {
  const { email, password } = await createAccount("contributor");
  const wrongPassword = await postForm("/login", {
    email,
    password: "incorrect-password",
  });
  assert.equal(wrongPassword.status, 401);
  assert.match(await wrongPassword.text(), /Invalid email or password/);

  const anonymousSessionId = `prelogin-${crypto.randomUUID()}`;
  const signedAnonymousId = signature.sign(
    anonymousSessionId,
    testSessionSecret,
  );
  const anonymousCookie = `connect.sid=${encodeURIComponent(`s:${signedAnonymousId}`)}`;
  const login = await postForm("/login", { email, password }, anonymousCookie);

  assert.equal(login.status, 302);
  assert.equal(login.headers.get("location"), "/dashboard");
  const cookie = getSessionCookie(login);
  assert.ok(cookie);
  const sessionId = getSessionId(cookie);
  assert.ok(sessionId);
  assert.notEqual(sessionId, anonymousSessionId);

  const setCookie = login.headers
    .getSetCookie()
    .find((header) => header.startsWith("connect.sid="));
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);
  assert.doesNotMatch(setCookie, /; Secure/i);

  const storedSession = await mongoose.connection.db
    .collection("sessions")
    .findOne({ _id: sessionId });
  assert.ok(storedSession);

  const anonymousAdminPage = await fetch(baseUrl + "/admin", {
    redirect: "manual",
  });
  assert.equal(anonymousAdminPage.status, 302);
  assert.equal(anonymousAdminPage.headers.get("location"), "/login");

  const contributorPage = await fetch(baseUrl + "/contributor", {
    headers: { Cookie: cookie },
  });
  assert.equal(contributorPage.status, 200);
  const forbiddenAdminPage = await fetch(baseUrl + "/admin", {
    headers: { Cookie: cookie },
  });
  assert.equal(forbiddenAdminPage.status, 403);

  const logout = await postForm("/logout", {}, cookie);
  assert.equal(logout.status, 302);
  assert.match(
    logout.headers
      .getSetCookie()
      .find((header) => header.startsWith("connect.sid=")),
    /Max-Age=0|Expires=Thu, 01 Jan 1970/i,
  );
  assert.equal(
    await mongoose.connection.db
      .collection("sessions")
      .findOne({ _id: sessionId }),
    null,
  );
  const afterLogout = await fetch(baseUrl + "/contributor", {
    headers: { Cookie: cookie },
    redirect: "manual",
  });
  assert.equal(afterLogout.status, 302);
  assert.equal(afterLogout.headers.get("location"), "/login");
});

test("admin can access admin routes but not contributor-only routes", async () => {
  const { email, password } = await createAccount("admin");
  const login = await postForm("/login", { email, password });
  assert.equal(login.status, 302);
  const cookie = getSessionCookie(login);
  assert.ok(cookie);

  const adminPage = await fetch(baseUrl + "/admin", {
    headers: { Cookie: cookie },
  });
  assert.equal(adminPage.status, 200);

  const contributorPage = await fetch(baseUrl + "/contributor", {
    headers: { Cookie: cookie },
  });
  assert.equal(contributorPage.status, 403);
});

test("admins can manage accounts, disabled users cannot sign in, and the last active admin is protected", async () => {
  const { user: administrator, email, password } = await createAccount("admin");
  const adminLogin = await postForm("/login", { email, password });
  const adminCookie = getSessionCookie(adminLogin);
  const { user: contributor, email: contributorEmail, password: contributorPassword } = await createAccount("contributor");
  const contributorLogin = await postForm("/login", {
    email: contributorEmail,
    password: contributorPassword,
  });
  const contributorCookie = getSessionCookie(contributorLogin);

  const accountList = await fetch(baseUrl + "/contributors", {
    headers: { Cookie: adminCookie },
  });
  const accountHtml = await accountList.text();
  assert.equal(accountList.status, 200);
  assert.match(accountHtml, new RegExp(contributorEmail));
  assert.doesNotMatch(accountHtml, /passwordHash|FIELD_ENCRYPTION_KEY/);

  const forbiddenManagement = await postForm(
    `/admin/users/${contributor._id}/activation`,
    { action: "deactivate" },
    contributorCookie,
  );
  assert.equal(forbiddenManagement.status, 403);

  const deactivation = await postForm(
    `/admin/users/${contributor._id}/activation`,
    { action: "deactivate" },
    adminCookie,
  );
  assert.equal(deactivation.status, 302);
  const disabledLogin = await postForm("/login", {
    email: contributorEmail,
    password: contributorPassword,
  });
  assert.equal(disabledLogin.status, 401);
  assert.match(await disabledLogin.text(), /Invalid email or password/);
  const disabledSession = await fetch(baseUrl + "/dashboard", {
    headers: { Cookie: contributorCookie },
    redirect: "manual",
  });
  assert.equal(disabledSession.status, 302);
  assert.equal(disabledSession.headers.get("location"), "/login?disabled=1");

  await User.updateMany(
    { role: "admin", _id: { $ne: administrator._id } },
    { $set: { isActive: false } },
  );
  const demotion = await postForm(
    `/admin/users/${administrator._id}/role`,
    { role: "contributor" },
    adminCookie,
  );
  assert.equal(demotion.status, 302);
  assert.equal(demotion.headers.get("location"), "/contributors?error=last-admin");
  assert.equal((await User.findById(administrator._id)).role, "admin");
});

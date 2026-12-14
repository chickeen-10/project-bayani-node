const assert = require("node:assert/strict");
const { after, before, test } = require("node:test");
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");
const User = require("../models/User");

const previousMongoUri = process.env.MONGODB_URI;
const previousSessionSecret = process.env.SESSION_SECRET;
const previousEncryptionKey = process.env.FIELD_ENCRYPTION_KEY;
let mongoServer;
let server;
let baseUrl;

function getCookie(response) {
  return response.headers
    .getSetCookie()
    .find((header) => header.startsWith("connect.sid="))
    ?.split(";", 1)[0];
}

function getCsrfToken(html) {
  return html.match(/name="_csrf" value="([0-9a-f]{64})"/)?.[1];
}

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  process.env.MONGODB_URI = mongoServer.getUri();
  process.env.SESSION_SECRET = "upload-limit-test-session-secret-at-least-32-characters";
  process.env.FIELD_ENCRYPTION_KEY = "1234567890abcdef".repeat(4);
  await connectToDatabase(mongoServer.getUri());
  await User.create({
    name: "Upload Limit Contributor",
    email: "upload-limit@example.test",
    passwordHash: await bcrypt.hash("Upload-limit-password", 4),
    role: "contributor",
  });
  const createApp = require("../server");
  server = createApp().listen(0);
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  await mongoose.disconnect();
  if (mongoServer) await mongoServer.stop();
  for (const [name, previousValue] of [
    ["MONGODB_URI", previousMongoUri],
    ["SESSION_SECRET", previousSessionSecret],
    ["FIELD_ENCRYPTION_KEY", previousEncryptionKey],
  ]) {
    if (previousValue === undefined) delete process.env[name];
    else process.env[name] = previousValue;
  }
});

test("material submission upload endpoint enforces its request rate limit", async () => {
  const loginPage = await fetch(baseUrl + "/login");
  const loginHtml = await loginPage.text();
  const anonymousCookie = getCookie(loginPage);
  const login = await fetch(baseUrl + "/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: anonymousCookie,
    },
    body: new URLSearchParams({
      email: "upload-limit@example.test",
      password: "Upload-limit-password",
      _csrf: getCsrfToken(loginHtml),
    }),
    redirect: "manual",
  });
  assert.equal(login.status, 302);
  const cookie = getCookie(login);
  const activePage = await fetch(baseUrl + "/login", {
    headers: { Cookie: cookie },
  });
  const token = getCsrfToken(await activePage.text());

  for (let attempt = 0; attempt < 30; attempt += 1) {
    const response = await fetch(baseUrl + "/materials", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookie,
      },
      body: new URLSearchParams({ _csrf: token }),
      redirect: "manual",
    });
    assert.equal(response.status, 400);
  }
  const limited = await fetch(baseUrl + "/materials", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookie,
    },
    body: new URLSearchParams({ _csrf: token }),
    redirect: "manual",
  });
  assert.equal(limited.status, 429);
});

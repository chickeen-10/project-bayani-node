const assert = require("node:assert/strict");
const { after, before, test } = require("node:test");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");

const previousMongoUri = process.env.MONGODB_URI;
const previousSessionSecret = process.env.SESSION_SECRET;
const previousEncryptionKey = process.env.FIELD_ENCRYPTION_KEY;
const previousNodeEnv = process.env.NODE_ENV;
const previousCloudinaryCloudName = process.env.CLOUDINARY_CLOUD_NAME;
const previousCloudinaryApiKey = process.env.CLOUDINARY_API_KEY;
const previousCloudinaryApiSecret = process.env.CLOUDINARY_API_SECRET;
const testSessionSecret = "security-test-session-secret-with-at-least-32-chars";
const testEncryptionKey = "fedcba9876543210".repeat(4);
let mongoServer;
let app;
let server;
let baseUrl;
let productionServer;

function getSessionCookie(response) {
  const cookie = response.headers
    .getSetCookie()
    .find((header) => header.startsWith("connect.sid="));
  return cookie?.split(";", 1)[0];
}

function getCsrfToken(html) {
  return html.match(/name="_csrf" value="([0-9a-f]{64})"/)?.[1];
}

async function postForm(url, path, values, cookie) {
  return fetch(url + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookie,
    },
    body: new URLSearchParams(values),
    redirect: "manual",
  });
}

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  const testUri = mongoServer.getUri();
  process.env.MONGODB_URI = testUri;
  process.env.SESSION_SECRET = testSessionSecret;
  process.env.FIELD_ENCRYPTION_KEY = testEncryptionKey;
  process.env.NODE_ENV = "test";
  await connectToDatabase(testUri);

  const createApp = require("../server");
  app = createApp();
  server = app.listen(0);
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (productionServer) {
    await new Promise((resolve) => productionServer.close(resolve));
  }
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
    ["NODE_ENV", previousNodeEnv],
    ["CLOUDINARY_CLOUD_NAME", previousCloudinaryCloudName],
    ["CLOUDINARY_API_KEY", previousCloudinaryApiKey],
    ["CLOUDINARY_API_SECRET", previousCloudinaryApiSecret],
  ]) {
    if (previousValue === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = previousValue;
    }
  }
});

test("Helmet emits expected security headers and CSRF rejects missing tokens", async () => {
  const page = await fetch(baseUrl + "/register");
  const html = await page.text();
  const cookie = getSessionCookie(page);
  const csrfToken = getCsrfToken(html);

  assert.equal(page.status, 200);
  assert.equal(page.headers.get("x-content-type-options"), "nosniff");
  assert.ok(page.headers.get("x-frame-options"));
  assert.equal(page.headers.get("x-powered-by"), null);
  assert.equal(page.headers.get("strict-transport-security"), null);
  assert.equal(page.headers.get("cache-control"), "no-store");
  assert.match(
    page.headers.get("content-security-policy"),
    /default-src 'self'/,
  );
  assert.match(
    page.headers.get("content-security-policy"),
    /https:\/\/cdn\.jsdelivr\.net/,
  );
  assert.ok(cookie);
  assert.ok(csrfToken);

  const missingToken = await postForm(
    baseUrl,
    "/register",
    {
      name: "Blocked Registration",
      email: "csrf-blocked@example.test",
      password: "Long-enough-test-password",
    },
    cookie,
  );
  assert.equal(missingToken.status, 403);
  assert.match(await missingToken.text(), /form expired or is invalid/i);

  const mismatchedToken = await postForm(
    baseUrl,
    "/register",
    {
      name: "Blocked Registration",
      email: "csrf-blocked@example.test",
      password: "Long-enough-test-password",
      _csrf: "0".repeat(64),
    },
    cookie,
  );
  assert.equal(mismatchedToken.status, 403);
});

test("registration and login endpoints enforce their rate limits", async () => {
  const registerPage = await fetch(baseUrl + "/register");
  const registerHtml = await registerPage.text();
  const registerCookie = getSessionCookie(registerPage);
  const registerToken = getCsrfToken(registerHtml);

  // Two earlier CSRF failures count toward the registration limit of five.
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const response = await postForm(
      baseUrl,
      "/register",
      {
        name: "Rate Limit Test",
        email: "not-an-email",
        password: "Long-enough-test-password",
        _csrf: registerToken,
      },
      registerCookie,
    );
    assert.equal(response.status, 400);
  }
  const registrationLimited = await postForm(
    baseUrl,
    "/register",
    {
      name: "Rate Limit Test",
      email: "not-an-email",
      password: "Long-enough-test-password",
      _csrf: registerToken,
    },
    registerCookie,
  );
  assert.equal(registrationLimited.status, 429);

  const loginPage = await fetch(baseUrl + "/login");
  const loginHtml = await loginPage.text();
  const loginCookie = getSessionCookie(loginPage);
  const loginToken = getCsrfToken(loginHtml);

  for (let attempt = 0; attempt < 10; attempt += 1) {
    const response = await postForm(
      baseUrl,
      "/login",
      {
        email: "missing-user@example.test",
        password: "incorrect-password",
        _csrf: loginToken,
      },
      loginCookie,
    );
    assert.equal(response.status, 401);
  }
  const loginLimited = await postForm(
    baseUrl,
    "/login",
    {
      email: "missing-user@example.test",
      password: "incorrect-password",
      _csrf: loginToken,
    },
    loginCookie,
  );
  assert.equal(loginLimited.status, 429);
});

test("production sessions trust one proxy hop and set Secure cookies", async () => {
  process.env.CLOUDINARY_CLOUD_NAME = "test-cloud";
  process.env.CLOUDINARY_API_KEY = "test-key";
  process.env.CLOUDINARY_API_SECRET = "test-secret";
  process.env.NODE_ENV = "production";
  const createApp = require("../server");
  const productionApp = createApp();
  assert.equal(productionApp.get("trust proxy"), 1);

  productionServer = productionApp.listen(0);
  await new Promise((resolve, reject) => {
    productionServer.once("listening", resolve);
    productionServer.once("error", reject);
  });
  const productionUrl = `http://127.0.0.1:${productionServer.address().port}`;
  const response = await fetch(productionUrl + "/login", {
    headers: { "X-Forwarded-Proto": "https" },
  });
  const cookie = response.headers
    .getSetCookie()
    .find((header) => header.startsWith("connect.sid="));

  assert.equal(response.status, 200);
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Lax/i);
  assert.match(cookie, /; Secure/i);
  assert.ok(response.headers.get("strict-transport-security"));
});

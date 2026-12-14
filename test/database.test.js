const assert = require("node:assert/strict");
const { after, before, test } = require("node:test");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");
const User = require("../models/User");
const Material = require("../models/Material");
const Review = require("../models/Review");
const previousSessionSecret = process.env.SESSION_SECRET;
const previousEncryptionKey = process.env.FIELD_ENCRYPTION_KEY;
process.env.SESSION_SECRET ||=
  "test-only-session-secret-value-at-least-32-chars";
process.env.FIELD_ENCRYPTION_KEY ||= "abcdef0123456789".repeat(4);
const testPasswordHash = bcrypt.hashSync("test-only-password", 4);

let mongoServer;
let app;
let webServer;

test("connection diagnostics distinguish missing URI and redact credentials", () => {
  const missingUriError = new Error("MONGODB_URI is not set.");
  missingUriError.name = "MissingMongoUriError";
  missingUriError.code = "MONGODB_URI_MISSING";

  const missingMessage = connectToDatabase.formatConnectionError(
    missingUriError,
    "",
  );
  assert.match(missingMessage, /MissingMongoUriError/);
  assert.match(missingMessage, /MONGODB_URI_MISSING/);

  const testUri =
    "mongodb+srv://test-user:test-password@cluster.example.test/test";
  const authError = new Error(`Authentication failed for ${testUri}`);
  authError.name = "MongoServerError";
  authError.code = 8000;
  authError.codeName = "AtlasError";

  const authMessage = connectToDatabase.formatConnectionError(
    authError,
    testUri,
  );
  assert.match(authMessage, /MongoServerError/);
  assert.match(authMessage, /code=8000/);
  assert.match(authMessage, /codeName=AtlasError/);
  assert.doesNotMatch(
    authMessage,
    /test-user|test-password|cluster\.example\.test/,
  );
});

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  await connectToDatabase(mongoServer.getUri());
  const createApp = require("../server");
  app = createApp();
});

after(async () => {
  if (webServer) {
    await new Promise((resolve) => webServer.close(resolve));
  }
  await mongoose.disconnect();
  if (mongoServer) {
    await mongoServer.stop();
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

test("schemas require key fields and reject invalid enum values", async () => {
  await assert.rejects(new User().validate(), (error) => {
    assert.ok(error.errors.name);
    assert.ok(error.errors.email);
    return true;
  });

  await assert.rejects(
    new User({
      name: "Test Person",
      email: "test@example.test",
      role: "owner",
    }).validate(),
    (error) => Boolean(error.errors.role),
  );

  await assert.rejects(new Material().validate(), (error) => {
    assert.ok(error.errors.title);
    assert.ok(error.errors.description);
    assert.ok(error.errors.category);
    assert.ok(error.errors.contributor);
    return true;
  });

  await assert.rejects(new Review({ decision: "maybe" }).validate(), (error) =>
    Boolean(
      error.errors.decision && error.errors.material && error.errors.reviewer,
    ),
  );
});

test("ObjectId references populate contributor, material, reviewer, and reviews", async () => {
  const contributor = await User.create({
    name: "Maya Santos",
    email: "maya@example.test",
    passwordHash: testPasswordHash,
    role: "contributor",
  });
  const admin = await User.create({
    name: "Noah Reyes",
    email: "noah@example.test",
    passwordHash: testPasswordHash,
    role: "admin",
  });
  const material = await Material.create({
    title: "Community Garden Guide",
    description: "A fictional guide for shared gardens.",
    category: "Community Learning",
    contributor: contributor._id,
  });
  const review = await Review.create({
    material: material._id,
    reviewer: admin._id,
    decision: "revision_requested",
    comment: "Add a maintenance checklist.",
  });

  const populatedMaterial = await Material.findById(material._id)
    .populate("contributor")
    .populate({
      path: "reviews",
      populate: [{ path: "reviewer" }, { path: "material" }],
    });

  assert.equal(populatedMaterial.contributor.name, "Maya Santos");
  assert.equal(populatedMaterial.reviews.length, 1);
  assert.equal(populatedMaterial.reviews[0].reviewer.name, "Noah Reyes");
  assert.equal(
    populatedMaterial.reviews[0].material.title,
    "Community Garden Guide",
  );

  const populatedReview = await Review.findById(review._id)
    .populate("material")
    .populate("reviewer");
  assert.equal(populatedReview.material.title, "Community Garden Guide");
  assert.equal(populatedReview.reviewer.role, "admin");
});

test("Express landing page starts and renders successfully", async () => {
  webServer = app.listen(0);
  await new Promise((resolve, reject) => {
    webServer.once("listening", resolve);
    webServer.once("error", reject);
  });

  const { port } = webServer.address();
  const response = await fetch(`http://127.0.0.1:${port}/`);
  const html = await response.text();

  assert.equal(response.status, 200);
  assert.match(html, /Project Bayani/);

  const health = await fetch(`http://127.0.0.1:${port}/health`);
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { status: "ok" });
});

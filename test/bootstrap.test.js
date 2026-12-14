const assert = require("node:assert/strict");
const { after, before, test } = require("node:test");
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");
const User = require("../models/User");
const Material = require("../models/Material");
const Review = require("../models/Review");
const { createFirstAdmin } = require("../scripts/create-first-admin");
const { seedDemoData } = require("../scripts/seed-demo");

const previousMongoUri = process.env.MONGODB_URI;
let mongoServer;

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  await connectToDatabase(mongoServer.getUri());
});

after(async () => {
  await mongoose.disconnect();
  if (mongoServer) await mongoServer.stop();
  if (previousMongoUri === undefined) delete process.env.MONGODB_URI;
  else process.env.MONGODB_URI = previousMongoUri;
});

test("first-admin setup hashes credentials and refuses a second bootstrap", async () => {
  const password = "Bootstrap-only-test-password";
  const admin = await createFirstAdmin({
    name: "Initial Administrator",
    email: "first-admin@example.test",
    password,
  });
  assert.equal(admin.role, "admin");
  assert.equal(admin.isActive, true);
  assert.notEqual(admin.passwordHash, password);
  assert.equal(await bcrypt.compare(password, admin.passwordHash), true);
  await assert.rejects(
    createFirstAdmin({
      name: "Second Administrator",
      email: "second-admin@example.test",
      password,
    }),
    /administrator already exists/i,
  );
  assert.equal(await User.countDocuments({ role: "admin" }), 1);
});

test("demo seed is explicit, idempotent, and refuses production mode", async () => {
  const result = await seedDemoData({ contributorPassword: "Demo-seed-test-password" });
  assert.equal(result.createdMaterials, 2);
  assert.equal(await Material.countDocuments(), 2);
  assert.equal(await Review.countDocuments(), 2);

  const secondRun = await seedDemoData();
  assert.equal(secondRun.createdMaterials, 0);
  assert.equal(await Material.countDocuments(), 2);

  const previousNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  try {
    await assert.rejects(seedDemoData(), /disabled when NODE_ENV=production/i);
    assert.equal(await Material.countDocuments(), 2);
  } finally {
    if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
  }
});

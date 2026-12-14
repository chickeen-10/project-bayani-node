require("dotenv").config({ quiet: true });

const bcrypt = require("bcryptjs");
const readline = require("node:readline");
const mongoose = require("mongoose");
const connectToDatabase = require("../config/database");
const User = require("../models/User");
const Material = require("../models/Material");
const Review = require("../models/Review");
const { users, materials, reviews } = require("../seeds/sampleData");

async function seedDemoData({ contributorPassword } = {}) {
  if (process.env.NODE_ENV === "production") {
    throw new Error("Demo data seeding is disabled when NODE_ENV=production.");
  }
  const admin = await User.findOne({ role: "admin", isActive: { $ne: false } });
  if (!admin) {
    throw new Error("Create the first administrator before seeding demo data.");
  }

  const contributorFixture = users.find((user) => user.role === "contributor");
  let contributor = await User.findOne({ email: contributorFixture.email });
  if (!contributor) {
    if (
      typeof contributorPassword !== "string" ||
      contributorPassword.length < 8 ||
      Buffer.byteLength(contributorPassword, "utf8") > 72
    ) {
      throw new Error("A demo contributor password of 8 to 72 bytes is required.");
    }
    contributor = await User.create({
      ...contributorFixture,
      passwordHash: await bcrypt.hash(contributorPassword, 12),
      isActive: true,
    });
  }

  let createdMaterials = 0;
  for (const fixture of materials) {
    const existing = await Material.findOne({
      title: fixture.title,
      contributor: contributor._id,
    });
    if (existing) continue;

    const reviewFixture = reviews.find(
      (review) => review.materialTitle === fixture.title,
    );
    if (!reviewFixture) {
      throw new Error(`No moderation fixture exists for ${fixture.title}.`);
    }
    const material = await Material.create({
      title: fixture.title,
      description: fixture.description,
      category: fixture.category,
      subject: fixture.subject,
      gradeLevel: fixture.gradeLevel,
      resourceType: fixture.resourceType,
      learningObjective: fixture.learningObjective,
      contributor: contributor._id,
      status: reviewFixture.decision,
      submittedAt: new Date(),
      publishedAt: reviewFixture.decision === "approved" ? new Date() : null,
    });
    try {
      await Review.create({
        material: material._id,
        reviewer: admin._id,
        decision: reviewFixture.decision,
        comment: reviewFixture.comment,
      });
      createdMaterials += 1;
    } catch (error) {
      await Material.deleteOne({ _id: material._id });
      throw error;
    }
  }
  return { contributor, createdMaterials };
}

function ask(question) {
  const interfaceHandle = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  return new Promise((resolve) =>
    interfaceHandle.question(question, (answer) => {
      interfaceHandle.close();
      resolve(answer);
    }),
  );
}

function askHidden(question) {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== "function") {
    throw new Error("Run this command in an interactive terminal so the password can be entered privately.");
  }
  return new Promise((resolve, reject) => {
    let password = "";
    const cleanup = () => {
      input.removeListener("data", onData);
      input.setRawMode(false);
      input.pause();
      process.stdout.write("\n");
    };
    const onData = (chunk) => {
      for (const character of chunk) {
        if (character === "\u0003") {
          cleanup();
          reject(new Error("Demo seeding cancelled."));
          return;
        }
        if (character === "\r" || character === "\n") {
          cleanup();
          resolve(password);
          return;
        }
        if (character === "\u0008" || character === "\u007f") password = password.slice(0, -1);
        else password += character;
      }
    };
    process.stdout.write(question);
    input.setEncoding("utf8");
    input.setRawMode(true);
    input.resume();
    input.on("data", onData);
  });
}

async function main() {
  if (process.env.NODE_ENV === "production") {
    throw new Error("Demo data seeding is disabled when NODE_ENV=production.");
  }
  if (!process.stdin.isTTY) {
    throw new Error("Demo seeding requires an interactive terminal confirmation.");
  }
  await connectToDatabase();
  const databaseName = mongoose.connection.db.databaseName;
  console.log(`Target database: ${databaseName}`);
  const confirmation = await ask(`Type the database name (${databaseName}) to continue: `);
  if (confirmation !== databaseName) {
    throw new Error("Database confirmation did not match; no demo records were inserted.");
  }

  const contributorFixture = users.find((user) => user.role === "contributor");
  const existingContributor = await User.findOne({ email: contributorFixture.email });
  let contributorPassword;
  if (!existingContributor) {
    contributorPassword = await askHidden("Demo contributor password (hidden): ");
    const confirmationPassword = await askHidden("Confirm password (hidden): ");
    if (contributorPassword !== confirmationPassword) {
      throw new Error("The passwords did not match.");
    }
  }

  const result = await seedDemoData({ contributorPassword });
  console.log(`Demo contributor: ${result.contributor.email}`);
  console.log(`New fictional materials: ${result.createdMaterials}`);
}

if (require.main === module) {
  main()
    .catch((error) => {
      console.error(error.message || "Demo seeding failed.");
      process.exitCode = 1;
    })
    .finally(async () => {
      if (mongoose.connection.readyState !== 0) await mongoose.disconnect();
    });
}

module.exports = { seedDemoData };

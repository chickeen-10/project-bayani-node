require("dotenv").config({ quiet: true });

const bcrypt = require("bcryptjs");
const readline = require("node:readline");
const connectToDatabase = require("../config/database");
const User = require("../models/User");

async function createFirstAdmin({ name, email, password }) {
  const cleanName = String(name || "").trim();
  const cleanEmail = String(email || "").trim().toLowerCase();
  if (!cleanName || cleanName.length > 80) {
    throw new Error("Name must contain between 1 and 80 characters.");
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) || cleanEmail.length > 254) {
    throw new Error("Enter a valid email address.");
  }
  if (
    typeof password !== "string" ||
    password.length < 8 ||
    Buffer.byteLength(password, "utf8") > 72
  ) {
    throw new Error("Password must be at least 8 characters and no more than 72 bytes.");
  }
  if (await User.exists({ role: "admin" })) {
    throw new Error("An administrator already exists; first-admin setup is closed.");
  }
  const passwordHash = await bcrypt.hash(password, 12);
  return User.create({
    name: cleanName,
    email: cleanEmail,
    passwordHash,
    role: "admin",
    isActive: true,
  });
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
          reject(new Error("Administrator setup cancelled."));
          return;
        }
        if (character === "\r" || character === "\n") {
          cleanup();
          resolve(password);
          return;
        }
        if (character === "\u0008" || character === "\u007f") {
          password = password.slice(0, -1);
        } else {
          password += character;
        }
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
  const name = await ask("Administrator name: ");
  const email = await ask("Administrator email: ");
  const password = await askHidden("Administrator password (hidden): ");
  const confirmation = await askHidden("Confirm password (hidden): ");
  if (password !== confirmation) {
    throw new Error("The passwords did not match.");
  }

  await connectToDatabase();
  const account = await createFirstAdmin({ name, email, password });
  console.log(`First administrator created for ${account.email}.`);
}

if (require.main === module) {
  main()
    .catch((error) => {
      console.error(error.message || "Administrator setup failed.");
      process.exitCode = 1;
    })
    .finally(async () => {
      const mongoose = require("mongoose");
      if (mongoose.connection.readyState !== 0) {
        await mongoose.disconnect();
      }
    });
}

module.exports = { createFirstAdmin };

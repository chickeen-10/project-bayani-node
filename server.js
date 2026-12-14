require("dotenv").config({ quiet: true });

const { randomBytes, timingSafeEqual } = require("node:crypto");
const express = require("express");
const path = require("path");
const multer = require("multer");
const { pipeline } = require("node:stream/promises");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const { MongoStore } = require("connect-mongo");
const mongoose = require("mongoose");
const connectToDatabase = require("./config/database");
const User = require("./models/User");
const Material = require("./models/Material");
const Review = require("./models/Review");
const {
  encryptField,
  decryptField,
  getEncryptionKey,
} = require("./config/encryption");
const {
  deleteStoredFile,
  getStoredFileStream,
  getStorageProvider,
  storeUploadedFile,
  validateStorageConfiguration,
} = require("./config/fileStorage");
const {
  isAllowedExtensionAndMime,
  validateUploadedFile,
} = require("./config/uploadValidation");

const MAX_FILE_SIZE = 20 * 1024 * 1024;
const MAX_TOTAL_UPLOAD_SIZE = 40 * 1024 * 1024;
function formatFileSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "Unknown size";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

const aggregateMemoryStorage = {
  _handleFile(req, file, callback) {
    const chunks = [];
    let fileSize = 0;
    let finished = false;
    file.stream.on("data", (chunk) => {
      if (finished) return;
      fileSize += chunk.length;
      req.uploadBytes = (req.uploadBytes || 0) + chunk.length;
      if (req.uploadBytes > MAX_TOTAL_UPLOAD_SIZE) {
        finished = true;
        chunks.length = 0;
        const error = new Error("The combined upload size must be 40 MB or smaller.");
        error.code = "LIMIT_TOTAL_FILE_SIZE";
        callback(error);
        file.stream.destroy();
        return;
      }
      chunks.push(chunk);
    });
    file.stream.once("error", (error) => {
      if (finished) return;
      finished = true;
      callback(error);
    });
    file.stream.once("end", () => {
      if (finished) return;
      finished = true;
      callback(null, { buffer: Buffer.concat(chunks), size: fileSize });
    });
  },
  _removeFile(req, file, callback) {
    delete file.buffer;
    callback(null);
  },
};

const uploadFields = multer({
  storage: aggregateMemoryStorage,
  limits: {
    fileSize: MAX_FILE_SIZE,
    files: 6,
    fields: 30,
    fieldSize: 10 * 1024,
    parts: 40,
  },
  fileFilter(req, file, callback) {
    if (!isAllowedExtensionAndMime(file.originalname, file.mimetype)) {
      const error = new Error(
        "Choose a PDF, Word, PowerPoint, Excel, JPG, or PNG file.",
      );
      error.code = "INVALID_UPLOAD_TYPE";
      return callback(error);
    }
    callback(null, true);
  },
}).fields([
  { name: "primaryFile", maxCount: 1 },
  { name: "supportingAttachments", maxCount: 5 },
]);

function createApp() {
  const encryptionKey = getEncryptionKey();
  encryptionKey.fill(0);
  validateStorageConfiguration();

  const app = express();
  const isProduction = process.env.NODE_ENV === "production";
  const activeSessionSecret = process.env.SESSION_SECRET;
  if (!activeSessionSecret || activeSessionSecret.length < 32) {
    throw new Error("SESSION_SECRET must be set to at least 32 characters.");
  }
  const connection = mongoose.connection;
  const sessionStore = MongoStore.create({
    client: connection.getClient(),
    dbName: connection.db.databaseName,
    collectionName: "sessions",
    ttl: 24 * 60 * 60,
  });

  if (isProduction) {
    // The deployment must have exactly one trusted reverse proxy in front of Express.
    app.set("trust proxy", 1);
  }

  const contentSecurityPolicy = {
    defaultSrc: ["'self'"],
    baseUri: ["'self'"],
    connectSrc: ["'self'"],
    fontSrc: ["'self'", "https://cdn.jsdelivr.net", "data:"],
    formAction: ["'self'"],
    frameAncestors: ["'none'"],
    imgSrc: ["'self'", "data:"],
    objectSrc: ["'none'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "https://cdn.jsdelivr.net"],
    upgradeInsecureRequests: isProduction ? [] : null,
  };

  app.disable("x-powered-by");
  app.set("view engine", "ejs");
  app.set("views", path.join(__dirname, "views"));
  app.locals.formatFileSize = formatFileSize;
  app.use(
    helmet({
      contentSecurityPolicy: { directives: contentSecurityPolicy },
      strictTransportSecurity: isProduction ? undefined : false,
    }),
  );
  app.get("/health", (req, res) => {
    const databaseReady = mongoose.connection.readyState === 1;
    res.status(databaseReady ? 200 : 503).json({
      status: databaseReady ? "ok" : "unavailable",
    });
  });
  app.use(express.static(path.join(__dirname, "public")));
  app.use(express.urlencoded({ extended: false, limit: "10kb" }));
  app.use(
    session({
      name: "connect.sid",
      secret: activeSessionSecret,
      store: sessionStore,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        secure: isProduction,
        sameSite: "lax",
        maxAge: 24 * 60 * 60 * 1000,
        path: "/",
      },
    }),
  );
  app.use((req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) =>
      res.status(429).render("error", {
        message: "Too many sign-in attempts. Please wait and try again.",
      }),
  });
  const registrationLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) =>
      res.status(429).render("error", {
        message: "Too many registration attempts. Please wait and try again.",
      }),
  });
  const uploadLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) =>
      res.status(429).render("error", {
        message: "Too many uploads. Please wait before submitting more files.",
      }),
  });

  app.use((req, res, next) => {
    if (!req.session.csrfToken) {
      req.session.csrfToken = randomBytes(32).toString("hex");
    }
    res.locals.currentUser = req.session.user || null;
    res.locals.csrfToken = req.session.csrfToken;
    next();
  });

  function verifyCsrfToken(req, res, next) {
    const submittedToken = req.body?._csrf;
    const sessionToken = req.session.csrfToken;
    if (
      typeof submittedToken !== "string" ||
      typeof sessionToken !== "string" ||
      !/^[0-9a-f]{64}$/i.test(submittedToken) ||
      !/^[0-9a-f]{64}$/i.test(sessionToken)
    ) {
      return res.status(403).render("error", {
        message:
          "This form expired or is invalid. Reload the page and try again.",
      });
    }

    const submittedBuffer = Buffer.from(submittedToken, "hex");
    const sessionBuffer = Buffer.from(sessionToken, "hex");
    if (!timingSafeEqual(submittedBuffer, sessionBuffer)) {
      return res.status(403).render("error", {
        message:
          "This form expired or is invalid. Reload the page and try again.",
      });
    }
    next();
  }

  async function getActiveSessionUser(req, res) {
    if (!req.session.user) {
      return null;
    }
    const account = await User.findById(req.session.user.id).select(
      "name role isActive",
    );
    if (!account || account.isActive === false) {
      req.accountDisabled = Boolean(account && account.isActive === false);
      await new Promise((resolve) => req.session.destroy(() => resolve()));
      return null;
    }
    req.session.user = {
      id: account._id.toString(),
      name: account.name,
      role: account.role,
    };
    req.session.user.isActive = account.isActive !== false;
    res.locals.currentUser = req.session.user;
    return account;
  }

  function requireLogin(req, res, next) {
    getActiveSessionUser(req, res)
      .then((account) => {
        if (!account) {
          res.clearCookie("connect.sid", {
            httpOnly: true,
            secure: isProduction,
            sameSite: "lax",
            path: "/",
          });
          return res.redirect(req.accountDisabled ? "/login?disabled=1" : "/login");
        }
        next();
      })
      .catch(next);
  }

  function requireRole(role) {
    return (req, res, next) => {
      getActiveSessionUser(req, res)
        .then((account) => {
          if (!account) {
            res.clearCookie("connect.sid", {
              httpOnly: true,
              secure: isProduction,
              sameSite: "lax",
              path: "/",
            });
            return res.redirect(req.accountDisabled ? "/login?disabled=1" : "/login");
          }
          if (account.role !== role) {
            return res.status(403).render("dashboard", {
              pageTitle: "Access denied",
              message: "Your account does not have permission to view this page.",
              stats: null,
            });
          }
          next();
        })
        .catch(next);
    };
  }

  function regenerateSession(req) {
    return new Promise((resolve, reject) => {
      req.session.regenerate((error) => (error ? reject(error) : resolve()));
    });
  }

  function saveSession(req) {
    return new Promise((resolve, reject) => {
      req.session.save((error) => (error ? reject(error) : resolve()));
    });
  }

  function getMaterialFields(body = {}, existing = null) {
    const confidentialNotes = String(body.confidentialNotes || "");
    return {
      title: String(body.title || "").trim(),
      description: String(body.description || "").trim(),
      category: String(body.category || "").trim(),
      subject: String(body.subject || existing?.subject || "").trim(),
      gradeLevel: String(body.gradeLevel || existing?.gradeLevel || "").trim(),
      resourceType: String(body.resourceType || existing?.resourceType || ""),
      learningObjective: String(body.learningObjective ?? existing?.learningObjective ?? "").trim(),
      confidentialNotes: confidentialNotes.trim() ? confidentialNotes : "",
    };
  }

  function validateMaterialFields(fields) {
    if (!fields.title || fields.title.length > 150) {
      return "Title is required and must be 150 characters or fewer.";
    }
    if (!fields.description || fields.description.length > 3000) {
      return "Description is required and must be 3000 characters or fewer.";
    }
    if (!fields.category || fields.category.length > 60) {
      return "Category is required and must be 60 characters or fewer.";
    }
    if (!fields.subject || fields.subject.length > 80) {
      return "Enter a subject or learning area (80 characters or fewer).";
    }
    if (!fields.gradeLevel || fields.gradeLevel.length > 40) {
      return "Enter a grade level (40 characters or fewer).";
    }
    if (
      !["Lesson plan", "Worksheet", "Presentation", "Assessment", "Reading", "Activity", "Other"].includes(fields.resourceType)
    ) {
      return "Choose a valid resource type.";
    }
    if (fields.learningObjective.length > 500) {
      return "The learning objective must be 500 characters or fewer.";
    }
    if (fields.confidentialNotes.length > 2000) {
      return "Confidential notes must be 2000 characters or fewer.";
    }
    return null;
  }

  function parseMaterialUpload(req, res, next) {
    const contentLength = Number(req.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > MAX_TOTAL_UPLOAD_SIZE + 128 * 1024) {
      return res.status(413).render("error", {
        message: "The combined upload size must be 40 MB or smaller.",
      });
    }
    uploadFields(req, res, (error) => {
      if (error) {
        const status = ["LIMIT_FILE_SIZE", "LIMIT_TOTAL_FILE_SIZE"].includes(error.code) ? 413 : 400;
        const message =
          error.code === "LIMIT_TOTAL_FILE_SIZE"
            ? "The combined upload size must be 40 MB or smaller."
            : error.code === "LIMIT_FILE_SIZE"
            ? "Each file must be 20 MB or smaller."
            : error.code === "LIMIT_FILE_COUNT"
              ? "Upload one main file and no more than five supporting files."
              : error.message || "The uploaded files could not be accepted.";
        return res.status(status).render("error", { message });
      }

      const files = [
        ...(req.files?.primaryFile || []),
        ...(req.files?.supportingAttachments || []),
      ];
      try {
        for (const file of files) {
          file.validatedExtension = validateUploadedFile(file);
        }
      } catch (validationError) {
        return res.status(400).render("error", {
          message: validationError.message,
        });
      }
      next();
    });
  }

  async function storeRequestFiles(req) {
    const saved = [];
    try {
      const primaryUpload = req.files?.primaryFile?.[0];
      const attachments = req.files?.supportingAttachments || [];
      const primaryFile = primaryUpload
        ? await storeUploadedFile(primaryUpload, primaryUpload.validatedExtension)
        : null;
      if (primaryFile) saved.push(primaryFile);

      const supportingAttachments = [];
      for (const file of attachments) {
        const stored = await storeUploadedFile(file, file.validatedExtension);
        supportingAttachments.push(stored);
        saved.push(stored);
      }
      return { primaryFile, supportingAttachments, saved };
    } catch (error) {
      await Promise.allSettled(saved.map((file) => deleteStoredFile(file)));
      throw error;
    }
  }

  async function removeStoredFiles(files = []) {
    const results = await Promise.allSettled(
      files.filter(Boolean).map((file) => deleteStoredFile(file)),
    );
    const failures = results.filter((result) => result.status === "rejected");
    if (failures.length) {
      console.error(`${failures.length} stored material file(s) could not be deleted.`);
    }
    return failures.length === 0;
  }

  function materialForView(material, canSeePrivateData = true) {
    const view = material.toObject({ virtuals: true });
    view.confidentialNotes =
      canSeePrivateData && material.confidentialNotes
        ? decryptField(material.confidentialNotes)
        : "";
    if (!canSeePrivateData) {
      view.reviews = [];
    }
    return view;
  }

  function escapeRegExp(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  async function findAccessibleMaterial(
    req,
    populate = false,
    includeConfidentialNotes = false,
  ) {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return null;
    }

    const filter = { _id: req.params.id };
    if (req.session.user.role === "contributor") {
      filter.contributor = req.session.user.id;
    }

    let query = Material.findOne(filter);
    if (includeConfidentialNotes) {
      query = query.select("+confidentialNotes");
    }
    if (populate) {
      query = query.populate("contributor", "name").populate({
        path: "reviews",
        populate: { path: "reviewer", select: "name" },
      });
    }
    return query;
  }

  async function findViewableMaterial(
    req,
    { includePrivateData = true, includeReviews = true } = {},
  ) {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return null;
    }

    const user = req.session.user;
    let material;
    let canSeePrivateData = user.role === "admin";

    if (user.role === "admin") {
      let query = Material.findById(req.params.id);
      if (includePrivateData) query = query.select("+confidentialNotes");
      material = await query.populate("contributor", "name");
    } else {
      let ownerQuery = Material.findOne({
        _id: req.params.id,
        contributor: user.id,
      });
      if (includePrivateData) ownerQuery = ownerQuery.select("+confidentialNotes");
      material = await ownerQuery.populate("contributor", "name");

      if (material) {
        canSeePrivateData = true;
      } else {
        material = await Material.findOne({
          _id: req.params.id,
          status: "approved",
        }).populate("contributor", "name");
      }
    }
    if (!material) {
      return null;
    }

    if (canSeePrivateData && includeReviews) {
      await material.populate({
        path: "reviews",
        populate: { path: "reviewer", select: "name" },
      });
    } else {
      material.reviews = [];
    }

    const approval = await Review.findOne({
      material: material._id,
      decision: "approved",
    })
      .sort({ createdAt: -1 })
      .select("createdAt")
      .lean();

    return {
      material,
      canSeePrivateData,
      publishedAt: approval?.createdAt || null,
    };
  }

  async function getDashboardStats(user) {
    const match =
      user.role === "contributor"
        ? { contributor: new mongoose.Types.ObjectId(user.id) }
        : {};
    const [statusCounts, contributorCount, recentSubmissions, recentModeration] = await Promise.all([
      Material.aggregate([
        { $match: match },
        { $group: { _id: "$status", count: { $sum: 1 } } },
      ]),
      user.role === "admin"
        ? User.countDocuments({ role: "contributor" })
        : Promise.resolve(null),
      user.role === "admin"
        ? Material.find({})
            .sort({ submittedAt: -1 })
            .limit(5)
            .select("title status submittedAt contributor")
            .populate("contributor", "name")
            .lean()
        : Promise.resolve([]),
      user.role === "admin"
        ? Review.find({})
            .sort({ createdAt: -1 })
            .limit(5)
            .populate("reviewer", "name")
            .populate("material", "title")
            .lean()
        : Promise.resolve([]),
    ]);

    const stats = {
      total: 0,
      pending: 0,
      approved: 0,
      rejected: 0,
      revision_requested: 0,
    };
    for (const item of statusCounts) {
      stats.total += item.count;
      if (Object.hasOwn(stats, item._id)) {
        stats[item._id] = item.count;
      }
    }
    if (user.role === "admin") {
      stats.contributors = contributorCount;
      stats.recentSubmissions = recentSubmissions;
      stats.recentModeration = recentModeration;
    }
    return stats;
  }

  app.get("/", (req, res) => {
    res.render("index");
  });

  app.get("/register", (req, res) => {
    res.render("register", { error: null, name: "", email: "" });
  });

  app.post(
    "/register",
    registrationLimiter,
    verifyCsrfToken,
    async (req, res) => {
      const name = String(req.body.name || "").trim();
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();
      const password = String(req.body.password || "");

      let error = null;
      if (!name || name.length > 80) {
        error = "Enter a name between 1 and 80 characters.";
      } else if (
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254
      ) {
        error = "Enter a valid email address.";
      } else if (
        password.length < 8 ||
        Buffer.byteLength(password, "utf8") > 72
      ) {
        error =
          "Password must be at least 8 characters and no more than 72 bytes.";
      }

      if (error) {
        return res.status(400).render("register", { error, name, email });
      }

      try {
        const passwordHash = await bcrypt.hash(password, 12);
        await User.create({ name, email, passwordHash, role: "contributor" });
        res.redirect("/login?registered=1");
      } catch (createError) {
        if (createError.code === 11000) {
          return res.status(409).render("register", {
            error: "An account with that email already exists.",
            name,
            email,
          });
        }
        throw createError;
      }
    },
  );

  app.get("/login", (req, res) => {
    res.render("login", {
      error: null,
      email: "",
      registered: req.query.registered === "1",
      disabled: req.query.disabled === "1",
    });
  });

  app.post("/login", loginLimiter, verifyCsrfToken, async (req, res) => {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();
    const password = String(req.body.password || "");
    const invalidCredentials = () =>
      res.status(401).render("login", {
        error: "Invalid email or password.",
        email,
        registered: false,
        disabled: false,
      });

    if (
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      email.length > 254 ||
      Buffer.byteLength(password, "utf8") > 72
    ) {
      return invalidCredentials();
    }

    const user = await User.findOne({ email }).select("+passwordHash");
    if (
      !user ||
      user.isActive === false ||
      !(await bcrypt.compare(password, user.passwordHash))
    ) {
      return invalidCredentials();
    }

    await regenerateSession(req);
    req.session.user = {
      id: user._id.toString(),
      name: user.name,
      role: user.role,
    };
    req.session.csrfToken = randomBytes(32).toString("hex");
    await saveSession(req);
    res.redirect("/dashboard");
  });

  app.post("/logout", verifyCsrfToken, (req, res, next) => {
    req.session.destroy((error) => {
      if (error) {
        return next(error);
      }
      res.clearCookie("connect.sid", {
        httpOnly: true,
        secure: isProduction,
        sameSite: "lax",
        path: "/",
      });
      res.redirect("/");
    });
  });

  app.get("/dashboard", requireLogin, async (req, res) => {
    const stats = await getDashboardStats(req.session.user);
    res.render("dashboard", {
      pageTitle: "Your dashboard",
      message: null,
      stats,
    });
  });

  app.get("/admin", requireRole("admin"), async (req, res) => {
    res.render("dashboard", {
      pageTitle: "Admin area",
      message: "Admin access confirmed.",
      stats: await getDashboardStats(req.session.user),
    });
  });

  app.get("/contributor", requireRole("contributor"), async (req, res) => {
    res.render("dashboard", {
      pageTitle: "Contributor area",
      message: "Contributor access confirmed.",
      stats: await getDashboardStats(req.session.user),
    });
  });

  app.get("/account", requireLogin, async (req, res) => {
    const account = await User.findById(req.session.user.id).select(
      "name email role createdAt",
    );
    if (!account) {
      return res.status(404).render("error", {
        message: "Account not found. Please sign in again.",
      });
    }
    res.render("account", { account });
  });

  app.get("/contributors", requireRole("admin"), async (req, res) => {
    const accounts = await User.find({})
      .select("name email role isActive createdAt")
      .sort({ name: 1 })
      .lean();
    const notices = {
      activated: "Account activated.",
      deactivated: "Account deactivated.",
      role: "Account role updated.",
    };
    res.render("contributors", {
      accounts,
      notice: notices[req.query.notice] || null,
      error:
        req.query.error === "last-admin"
          ? "The change was blocked because at least one active admin must remain."
          : null,
    });
  });

  app.post(
    "/admin/users/:id/activation",
    requireRole("admin"),
    verifyCsrfToken,
    async (req, res) => {
      if (!mongoose.isValidObjectId(req.params.id)) {
        return res.status(404).render("error", { message: "Account not found." });
      }
      const account = await User.findById(req.params.id);
      if (!account) {
        return res.status(404).render("error", { message: "Account not found." });
      }

      if (!["activate", "deactivate"].includes(req.body.action)) {
        return res.status(400).render("error", {
          message: "Choose whether to activate or deactivate the account.",
        });
      }
      const shouldActivate = req.body.action === "activate";
      if (!shouldActivate && account.role === "admin" && account.isActive !== false) {
        const activeAdmins = await User.countDocuments({
          role: "admin",
          isActive: { $ne: false },
        });
        if (activeAdmins <= 1) {
          return res.redirect("/contributors?error=last-admin");
        }
      }

      account.isActive = shouldActivate;
      await account.save();
      res.redirect(`/contributors?notice=${shouldActivate ? "activated" : "deactivated"}`);
    },
  );

  app.post(
    "/admin/users/:id/role",
    requireRole("admin"),
    verifyCsrfToken,
    async (req, res) => {
      if (!mongoose.isValidObjectId(req.params.id)) {
        return res.status(404).render("error", { message: "Account not found." });
      }
      const account = await User.findById(req.params.id);
      if (!account) {
        return res.status(404).render("error", { message: "Account not found." });
      }

      const role = String(req.body.role || "");
      if (!["admin", "contributor"].includes(role)) {
        return res.status(400).render("error", { message: "Choose a valid account role." });
      }
      if (account.role === "admin" && role !== "admin" && account.isActive !== false) {
        const activeAdmins = await User.countDocuments({
          role: "admin",
          isActive: { $ne: false },
        });
        if (activeAdmins <= 1) {
          return res.redirect("/contributors?error=last-admin");
        }
      }

      account.role = role;
      await account.save();
      res.redirect("/contributors?notice=role");
    },
  );

  async function renderMaterialList(req, res, library = false) {
    const isAdmin = req.session.user.role === "admin";
    const search = (typeof req.query.q === "string" ? req.query.q : "")
      .trim()
      .slice(0, 100);
    const category = (
      typeof req.query.category === "string" ? req.query.category : ""
    )
      .trim()
      .slice(0, 60);
    const subject = (typeof req.query.subject === "string" ? req.query.subject : "")
      .trim()
      .slice(0, 80);
    const gradeLevel = (
      typeof req.query.gradeLevel === "string" ? req.query.gradeLevel : ""
    )
      .trim()
      .slice(0, 40);
    const resourceType =
      typeof req.query.resourceType === "string" ? req.query.resourceType : "";
    const requestedStatus =
      typeof req.query.status === "string" ? req.query.status : "";
    const allowedStatuses = [
      "pending",
      "approved",
      "rejected",
      "revision_requested",
    ];
    const status =
      !library && isAdmin && allowedStatuses.includes(requestedStatus)
        ? requestedStatus
        : "";
    const requestedSort =
      typeof req.query.sort === "string" ? req.query.sort : "newest";
    const sort = ["newest", "oldest"].includes(requestedSort)
      ? requestedSort
      : "newest";
    const requestedPage =
      typeof req.query.page === "string" && /^\d+$/.test(req.query.page)
        ? Number(req.query.page)
        : 1;
    const pageSize = 10;
    const filter = library ? { status: "approved" } : {};
    if (!library && req.session.user.role === "contributor") {
      filter.contributor = req.session.user.id;
    }
    if (search) {
      const searchPattern = new RegExp(escapeRegExp(search), "i");
      filter.$or = [{ title: searchPattern }, { description: searchPattern }];
    }
    if (category) {
      filter.category = category;
    }
    if (subject) filter.subject = subject;
    if (gradeLevel) filter.gradeLevel = gradeLevel;
    if (
      ["Lesson plan", "Worksheet", "Presentation", "Assessment", "Reading", "Activity", "Other"].includes(resourceType)
    ) {
      filter.resourceType = resourceType;
    }
    if (status) {
      filter.status = status;
    }

    const categoryFilter = library
      ? { status: "approved" }
      : isAdmin
        ? {}
        : { contributor: req.session.user.id };
    const [totalResults, categories, subjects, gradeLevels] = await Promise.all([
      Material.countDocuments(filter),
      Material.distinct("category", categoryFilter),
      Material.distinct("subject", categoryFilter),
      Material.distinct("gradeLevel", categoryFilter),
    ]);
    const totalPages = Math.max(1, Math.ceil(totalResults / pageSize));
    const page = Math.min(Math.max(1, requestedPage), totalPages);
    const materials = await Material.find(filter)
      .sort({
        createdAt: sort === "newest" ? -1 : 1,
        _id: sort === "newest" ? -1 : 1,
      })
      .skip((page - 1) * pageSize)
      .limit(pageSize)
      .populate("contributor", "name")
      .populate({
        path: "reviews",
        select: "material decision createdAt",
        options: { sort: { createdAt: -1 } },
      })
      .lean();
    for (const material of materials) {
      const approval = material.reviews?.find(
        (review) => review.decision === "approved",
      );
      material.publishedAt = approval?.createdAt || null;
      delete material.reviews;
    }
    const notices = {
      created: "Material submitted for review.",
      saved: "Material changes saved and submitted for review.",
      deleted: "Material deleted.",
      reviewed: "Moderation decision saved.",
    };
    const paginationUrl = (targetPage) => {
      const params = new URLSearchParams();
      if (search) params.set("q", search);
      if (category) params.set("category", category);
      if (subject) params.set("subject", subject);
      if (gradeLevel) params.set("gradeLevel", gradeLevel);
      if (resourceType) params.set("resourceType", resourceType);
      if (status) params.set("status", status);
      params.set("sort", sort);
      params.set("page", String(targetPage));
      const basePath = library ? "/library" : "/materials";
      return `${basePath}?${params.toString()}`;
    };

    res.render("materials", {
      materials,
      categories: categories.sort((left, right) => left.localeCompare(right)),
      search,
      category,
      subject,
      gradeLevel,
      resourceType,
      subjects: subjects.filter(Boolean).sort((a, b) => a.localeCompare(b)),
      gradeLevels: gradeLevels.filter(Boolean).sort((a, b) => a.localeCompare(b)),
      status,
      sort,
      page,
      pageSize,
      totalResults,
      totalPages,
      previousPageUrl: page > 1 ? paginationUrl(page - 1) : null,
      nextPageUrl: page < totalPages ? paginationUrl(page + 1) : null,
      notice: notices[req.query.notice] || null,
      isAdmin,
      isLibrary: library,
      formatFileSize,
    });
  }

  app.get("/materials", requireLogin, (req, res) =>
    renderMaterialList(req, res),
  );

  app.get("/library", requireLogin, (req, res) =>
    renderMaterialList(req, res, true),
  );

  app.get("/moderation", requireRole("admin"), (req, res) => {
    res.redirect("/materials?status=pending");
  });

  app.get("/materials/new", requireRole("contributor"), (req, res) => {
    res.render("material-form", {
      material: {
        title: "",
        description: "",
        category: "",
        subject: "",
        gradeLevel: "",
        resourceType: "Other",
        learningObjective: "",
        confidentialNotes: "",
      },
      error: null,
      isEdit: false,
      canDelete: false,
    });
  });

  app.post(
    "/materials",
    requireRole("contributor"),
    uploadLimiter,
    parseMaterialUpload,
    verifyCsrfToken,
    async (req, res) => {
      const fields = getMaterialFields(req.body);
      const error = validateMaterialFields(fields);
      if (error || !req.files?.primaryFile?.[0]) {
        return res.status(400).render("material-form", {
          material: fields,
          error: error || "Attach one primary learning resource file to submit.",
          isEdit: false,
          canDelete: false,
        });
      }

      const { confidentialNotes, ...publicFields } = fields;
      let encryptedNotes = null;
      try {
        if (confidentialNotes) {
          encryptedNotes = encryptField(confidentialNotes);
        }
      } catch {
        return res.status(503).render("material-form", {
          material: fields,
          error:
            "Confidential notes could not be saved. Configure a valid FIELD_ENCRYPTION_KEY and try again.",
          isEdit: false,
          canDelete: false,
        });
      }

      let storedFiles;
      try {
        storedFiles = await storeRequestFiles(req);
      } catch {
        return res.status(503).render("material-form", {
          material: fields,
          error: "The files could not be stored securely. Please try again.",
          isEdit: false,
          canDelete: false,
        });
      }

      try {
        const materialData = {
          ...publicFields,
          contributor: req.session.user.id,
          status: "pending",
          submittedAt: new Date(),
          primaryFile: storedFiles.primaryFile,
          supportingAttachments: storedFiles.supportingAttachments,
        };
        if (encryptedNotes) {
          materialData.confidentialNotes = encryptedNotes;
        }
        const material = await Material.create(materialData);
        res.redirect(`/materials/${material._id}?notice=created`);
      } catch (createError) {
        await removeStoredFiles(storedFiles.saved);
        throw createError;
      }
    },
  );

  app.get(
    "/materials/:id/edit",
    requireRole("contributor"),
    async (req, res) => {
      const material = await findAccessibleMaterial(req, false, true);
      if (!material) {
        return res.status(404).render("error", {
          message: "Material not found.",
        });
      }
      if (
        !["pending", "revision_requested", "approved"].includes(material.status)
      ) {
        return res.status(403).render("error", {
          message:
            "Only pending materials or materials requiring revision can be edited.",
        });
      }

      res.render("material-form", {
        material: materialForView(material),
        error: null,
        isEdit: true,
        canDelete: true,
      });
    },
  );

  app.post(
    "/materials/:id/edit",
    requireRole("contributor"),
    uploadLimiter,
    parseMaterialUpload,
    verifyCsrfToken,
    async (req, res) => {
      const material = await findAccessibleMaterial(req, false, true);
      if (!material) {
        return res.status(404).render("error", {
          message: "Material not found.",
        });
      }
      if (
        !["pending", "revision_requested", "approved"].includes(material.status)
      ) {
        return res.status(403).render("error", {
          message:
            "Only pending materials or materials requiring revision can be edited.",
        });
      }

      const fields = getMaterialFields(req.body, material);
      const error = validateMaterialFields(fields) ||
        ((material.supportingAttachments?.length || 0) +
          (req.files?.supportingAttachments?.length || 0) > 5
          ? "A material can have no more than five supporting attachments. Remove an existing attachment before adding another."
          : null);
      if (error) {
        return res.status(400).render("material-form", {
          material: { ...materialForView(material), ...fields },
          error,
          isEdit: true,
          canDelete: true,
        });
      }

      const { confidentialNotes, ...publicFields } = fields;
      let encryptedNotes = null;
      try {
        if (confidentialNotes) {
          encryptedNotes = encryptField(confidentialNotes);
        }
      } catch {
        return res.status(503).render("material-form", {
          material: { ...materialForView(material), ...fields },
          error:
            "Confidential notes could not be saved. Configure a valid FIELD_ENCRYPTION_KEY and try again.",
          isEdit: true,
          canDelete: true,
        });
      }

      let storedFiles;
      try {
        storedFiles = await storeRequestFiles(req);
      } catch {
        return res.status(503).render("material-form", {
          material: { ...materialForView(material), ...fields },
          error: "The files could not be stored securely. Please try again.",
          isEdit: true,
          canDelete: true,
        });
      }

      const previousPrimaryFile = material.primaryFile;
      material.set(publicFields);
      material.confidentialNotes = encryptedNotes;
      if (storedFiles.primaryFile) {
        material.primaryFile = storedFiles.primaryFile;
      }
      material.supportingAttachments.push(...storedFiles.supportingAttachments);
      material.submittedAt = new Date();
      if (["revision_requested", "approved"].includes(material.status)) {
        material.status = "pending";
        material.publishedAt = null;
      }
      try {
        await material.save();
      } catch (saveError) {
        await removeStoredFiles(storedFiles.saved);
        throw saveError;
      }
      if (storedFiles.primaryFile && previousPrimaryFile) {
        await removeStoredFiles([previousPrimaryFile]);
      }
      res.redirect(`/materials/${material._id}?notice=saved`);
    },
  );

  app.post(
    "/materials/:id/delete",
    requireLogin,
    verifyCsrfToken,
    async (req, res) => {
      if (!mongoose.isValidObjectId(req.params.id)) {
        return res.status(404).render("error", { message: "Material not found." });
      }
      const filter = { _id: req.params.id };
      if (req.session.user.role !== "admin") {
        filter.contributor = req.session.user.id;
      }
      const material = await Material.findOneAndDelete(filter);
      if (!material) {
        return res.status(404).render("error", {
          message: "Material not found or you do not have permission to delete it.",
        });
      }
      const [reviewCleanup, fileCleanup] = await Promise.allSettled([
        Review.deleteMany({ material: material._id }),
        removeStoredFiles([
          material.primaryFile,
          ...(material.supportingAttachments || []),
        ]),
      ]);
      const cleanupFailed =
        reviewCleanup.status === "rejected" ||
        fileCleanup.status === "rejected" ||
        fileCleanup.value === false;
      if (reviewCleanup.status === "rejected") {
        console.error("Related material reviews could not be deleted.");
      }
      if (cleanupFailed) {
        return res.status(503).render("error", {
          message: "The material was deleted, but cleanup of related reviews or stored files could not be completed. Please contact an administrator.",
        });
      }
      res.redirect("/materials?notice=deleted");
    },
  );

  app.post(
    "/materials/:id/attachments/:fileId/delete",
    requireLogin,
    verifyCsrfToken,
    async (req, res) => {
      if (
        !mongoose.isValidObjectId(req.params.id) ||
        !mongoose.isValidObjectId(req.params.fileId)
      ) {
        return res.status(404).render("error", { message: "Attachment not found." });
      }
      const filter = { _id: req.params.id };
      if (req.session.user.role !== "admin") {
        filter.contributor = req.session.user.id;
      }
      const material = await Material.findOne(filter);
      const attachment = material?.supportingAttachments.id(req.params.fileId);
      if (!material || !attachment) {
        return res.status(404).render("error", {
          message: "Attachment not found or you do not have permission to remove it.",
        });
      }

      const storedAttachment = attachment.toObject();
      material.supportingAttachments.pull(req.params.fileId);
      await material.save();
      try {
        await deleteStoredFile(storedAttachment);
      } catch {
        console.error("A removed material attachment could not be deleted from storage.");
        return res.status(503).render("error", {
          message: "The attachment was removed from the material, but its stored copy could not be deleted. Please contact an administrator.",
        });
      }
      res.redirect(`/materials/${material._id}?notice=attachment_removed`);
    },
  );

  app.get(
    "/materials/:id/files/:fileId/:action",
    requireLogin,
    async (req, res, next) => {
      try {
        if (!["preview", "download"].includes(req.params.action)) {
          return res.status(404).render("error", { message: "File not found." });
        }
        const result = await findViewableMaterial(req, {
          includePrivateData: false,
          includeReviews: false,
        });
        const files = result
          ? [result.material.primaryFile, ...(result.material.supportingAttachments || [])]
          : [];
        const file = files.find(
          (item) => item && item._id.toString() === req.params.fileId,
        );
        if (!file) {
          return res.status(404).render("error", { message: "File not found." });
        }

        const inlineTypes = new Set(["application/pdf", "image/jpeg", "image/png"]);
        if (req.params.action === "preview" && !inlineTypes.has(file.mimeType)) {
          return res.status(415).render("error", {
            message: "This file type cannot be previewed in the browser. Download it instead.",
          });
        }

        const safeName = file.originalName.replace(/[\r\n"\\]/g, "_");
        const disposition = req.params.action === "preview" ? "inline" : "attachment";
        res.set({
          "Content-Type": file.mimeType,
          "Content-Length": String(file.size),
          "Content-Disposition": `${disposition}; filename="${safeName}"; filename*=UTF-8''${encodeURIComponent(file.originalName)}`,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "private, no-store",
        });
        const stream = await getStoredFileStream(file);
        await pipeline(stream, res);
      } catch (error) {
        next(error);
      }
    },
  );

  app.get("/materials/:id", requireLogin, async (req, res) => {
    const result = await findViewableMaterial(req);
    if (!result) {
      return res.status(404).render("error", {
        message: "Material not found.",
      });
    }
    const { material, canSeePrivateData, publishedAt } = result;
    res.render("material-detail", {
      material: {
        ...materialForView(material, canSeePrivateData),
        publishedAt,
      },
      notice:
        {
          created: "Material submitted for review.",
          saved: "Material changes saved and submitted for review.",
          reviewed: "Moderation decision saved.",
          attachment_removed: "attachment_removed",
        }[req.query.notice] || null,
      isAdmin: req.session.user.role === "admin",
      canEdit:
        req.session.user.role === "contributor" &&
        canSeePrivateData &&
        ["pending", "revision_requested", "approved"].includes(material.status),
      canDelete:
        canSeePrivateData,
      showReviewHistory: canSeePrivateData,
      canRemoveAttachments: canSeePrivateData,
      formatFileSize,
      error: null,
    });
  });

  app.post(
    "/materials/:id/review",
    requireRole("admin"),
    verifyCsrfToken,
    async (req, res) => {
      const material = await findAccessibleMaterial(req);
      if (!material) {
        return res.status(404).render("error", {
          message: "Material not found.",
        });
      }
      if (material.status !== "pending") {
        return res.status(409).render("error", {
          message: "Only pending materials can receive a moderation decision.",
        });
      }

      const decision = String(req.body.decision || "");
      const comment = String(req.body.comment || "").trim();
      const allowedDecisions = ["approved", "rejected", "revision_requested"];
      let error = null;
      if (!allowedDecisions.includes(decision)) {
        error = "Choose a valid moderation decision.";
      } else if (comment.length > 1000) {
        error = "Moderation comments must be 1000 characters or fewer.";
      } else if (["rejected", "revision_requested"].includes(decision) && !comment) {
        error = decision === "rejected"
          ? "Add a comment explaining why this material was rejected."
          : "Add a comment explaining the requested revision.";
      }

      if (error) {
        const populatedMaterial = await findAccessibleMaterial(req, true, true);
        return res.status(400).render("material-detail", {
          material: {
            ...materialForView(populatedMaterial),
            publishedAt: null,
          },
          notice: null,
          isAdmin: true,
          canEdit: false,
          canDelete: false,
          showReviewHistory: true,
          canRemoveAttachments: true,
          formatFileSize,
          error,
        });
      }

      await Review.create({
        material: material._id,
        reviewer: req.session.user.id,
        decision,
        comment,
      });
      material.status = decision;
      material.publishedAt = decision === "approved" ? new Date() : null;
      await material.save();
      res.redirect(`/materials/${material._id}?notice=reviewed`);
    },
  );

  app.use((error, req, res, next) => {
    if (res.headersSent) {
      return next(error);
    }
    console.error(
      `Request failed: ${connectToDatabase.formatConnectionError(error)}`,
    );
    res.status(500).render("error", {
      message: "Something went wrong. Please try again.",
    });
  });

  return app;
}

async function startServer(port = process.env.PORT || 3000) {
  const encryptionKey = getEncryptionKey();
  encryptionKey.fill(0);
  await connectToDatabase();
  console.log("Connected to MongoDB.");
  const app = createApp();

  return new Promise((resolve, reject) => {
    const server = app.listen(port, () => {
      console.log(`Project Bayani is running at http://localhost:${port}`);
      resolve(server);
    });
    server.once("error", reject);
  });
}

if (require.main === module) {
  startServer().catch((error) => {
    console.error(
      `Project Bayani startup failed: ${connectToDatabase.formatConnectionError(error)}`,
    );
    process.exitCode = 1;
  });
}

module.exports = createApp;
module.exports.startServer = startServer;

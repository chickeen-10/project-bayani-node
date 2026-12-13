require("dotenv").config({ quiet: true });

const { randomBytes, timingSafeEqual } = require("node:crypto");
const express = require("express");
const path = require("path");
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

function createApp() {
  const encryptionKey = getEncryptionKey();
  encryptionKey.fill(0);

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
  app.use(
    helmet({
      contentSecurityPolicy: { directives: contentSecurityPolicy },
      strictTransportSecurity: isProduction ? undefined : false,
    }),
  );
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

  function requireLogin(req, res, next) {
    if (!req.session.user) {
      return res.redirect("/login");
    }
    next();
  }

  function requireRole(role) {
    return (req, res, next) => {
      if (!req.session.user) {
        return res.redirect("/login");
      }
      if (req.session.user.role !== role) {
        return res.status(403).render("dashboard", {
          pageTitle: "Access denied",
          message: "Your account does not have permission to view this page.",
        });
      }
      next();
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

  function getMaterialFields(body = {}) {
    const confidentialNotes = String(body.confidentialNotes || "");
    return {
      title: String(body.title || "").trim(),
      description: String(body.description || "").trim(),
      category: String(body.category || "").trim(),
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
    if (fields.confidentialNotes.length > 2000) {
      return "Confidential notes must be 2000 characters or fewer.";
    }
    return null;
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

  async function findViewableMaterial(req) {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return null;
    }

    const user = req.session.user;
    let material;
    let canSeePrivateData = user.role === "admin";

    if (user.role === "admin") {
      material = await Material.findById(req.params.id)
        .select("+confidentialNotes")
        .populate("contributor", "name");
    } else {
      material = await Material.findOne({
        _id: req.params.id,
        contributor: user.id,
      })
        .select("+confidentialNotes")
        .populate("contributor", "name");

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

    if (canSeePrivateData) {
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
    const [statusCounts, contributorCount] = await Promise.all([
      Material.aggregate([
        { $match: match },
        { $group: { _id: "$status", count: { $sum: 1 } } },
      ]),
      user.role === "admin"
        ? User.countDocuments({ role: "contributor" })
        : Promise.resolve(null),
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
      });

    if (
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      email.length > 254 ||
      Buffer.byteLength(password, "utf8") > 72
    ) {
      return invalidCredentials();
    }

    const user = await User.findOne({ email }).select("+passwordHash");
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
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
    const contributors = await User.find({ role: "contributor" })
      .select("name email createdAt")
      .sort({ name: 1 })
      .lean();
    res.render("contributors", { contributors });
  });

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
    if (status) {
      filter.status = status;
    }

    const categoryFilter = library
      ? { status: "approved" }
      : isAdmin
        ? {}
        : { contributor: req.session.user.id };
    const [totalResults, categories] = await Promise.all([
      Material.countDocuments(filter),
      Material.distinct("category", categoryFilter),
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
    verifyCsrfToken,
    async (req, res) => {
      const fields = getMaterialFields(req.body);
      const error = validateMaterialFields(fields);
      if (error) {
        return res.status(400).render("material-form", {
          material: fields,
          error,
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

      const materialData = {
        ...publicFields,
        contributor: req.session.user.id,
        status: "pending",
      };
      if (encryptedNotes) {
        materialData.confidentialNotes = encryptedNotes;
      }
      const material = await Material.create(materialData);
      res.redirect(`/materials/${material._id}?notice=created`);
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
        canDelete: material.status === "pending",
      });
    },
  );

  app.post(
    "/materials/:id/edit",
    requireRole("contributor"),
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

      const fields = getMaterialFields(req.body);
      const error = validateMaterialFields(fields);
      if (error) {
        return res.status(400).render("material-form", {
          material: { ...materialForView(material), ...fields },
          error,
          isEdit: true,
          canDelete: material.status === "pending",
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
          canDelete: material.status === "pending",
        });
      }

      material.set(publicFields);
      material.confidentialNotes = encryptedNotes;
      if (["revision_requested", "approved"].includes(material.status)) {
        material.status = "pending";
      }
      await material.save();
      res.redirect(`/materials/${material._id}?notice=saved`);
    },
  );

  app.post(
    "/materials/:id/delete",
    requireRole("contributor"),
    verifyCsrfToken,
    async (req, res) => {
      const material = await Material.findOneAndDelete({
        _id: mongoose.isValidObjectId(req.params.id) ? req.params.id : null,
        contributor: req.session.user.id,
        status: "pending",
      });
      if (!material) {
        return res.status(404).render("error", {
          message:
            "Pending material not found or you do not have permission to delete it.",
        });
      }
      await Review.deleteMany({ material: material._id });
      res.redirect("/materials?notice=deleted");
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
        }[req.query.notice] || null,
      isAdmin: req.session.user.role === "admin",
      canEdit:
        req.session.user.role === "contributor" &&
        canSeePrivateData &&
        ["pending", "revision_requested", "approved"].includes(material.status),
      canDelete:
        req.session.user.role === "contributor" &&
        canSeePrivateData &&
        material.status === "pending",
      showReviewHistory: canSeePrivateData,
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
      } else if (decision === "revision_requested" && !comment) {
        error = "Add a comment explaining the requested revision.";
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

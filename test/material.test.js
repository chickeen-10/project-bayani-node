const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { after, before, test } = require("node:test");
const bcrypt = require("bcryptjs");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

const connectToDatabase = require("../config/database");
const { decryptField } = require("../config/encryption");
const User = require("../models/User");
const Material = require("../models/Material");
const Review = require("../models/Review");

const previousMongoUri = process.env.MONGODB_URI;
const previousSessionSecret = process.env.SESSION_SECRET;
const previousEncryptionKey = process.env.FIELD_ENCRYPTION_KEY;
const previousUploadDir = process.env.UPLOAD_LOCAL_DIR;
const testUploadDir = path.join(os.tmpdir(), `bayani-test-uploads-${crypto.randomUUID()}`);
const testSessionSecret = "material-test-session-secret-with-at-least-32-chars";
const testEncryptionKey = "0123456789abcdef".repeat(4);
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

async function createAccount(role) {
  const account = {
    name: `${role} ${crypto.randomUUID()}`,
    email: `${role}-${crypto.randomUUID()}@example.test`,
    password: "Phase-five-test-password",
    role,
  };
  await User.create({
    name: account.name,
    email: account.email,
    passwordHash: await bcrypt.hash(account.password, 4),
    role,
  });
  return account;
}

async function login(account) {
  const response = await postForm("/login", {
    email: account.email,
    password: account.password,
  });
  assert.equal(response.status, 302);
  return getSessionCookie(response);
}

async function postMaterialUpload(cookie, fields, filename = "learning-resource.pdf", mimeType = "application/pdf", bytes = "%PDF-1.7\nTest learning resource", attachments = []) {
  const csrfPage = await fetch(baseUrl + "/login", {
    headers: cookie ? { Cookie: cookie } : {},
  });
  const csrfToken = getCsrfToken(await csrfPage.text());
  const requestCookie = getSessionCookie(csrfPage) || cookie;
  const form = new FormData();
  const completeFields = {
    subject: "General",
    gradeLevel: "All levels",
    resourceType: "Other",
    ...fields,
  };
  for (const [key, value] of Object.entries(completeFields)) {
    form.append(key, value);
  }
  form.append("primaryFile", new Blob([bytes], { type: mimeType }), filename);
  for (const attachment of attachments) {
    form.append("supportingAttachments", new Blob([attachment.bytes], { type: attachment.mimeType }), attachment.filename);
  }
  form.append("_csrf", csrfToken);
  const response = await fetch(baseUrl + "/materials", {
    method: "POST",
    headers: requestCookie ? { Cookie: requestCookie } : {},
    body: form,
    redirect: "manual",
  });
  return response;
}

async function submitMaterial(cookie, fields, attachments = []) {
  const response = await postMaterialUpload(
    cookie,
    fields,
    "learning-resource.pdf",
    "application/pdf",
    "%PDF-1.7\nTest learning resource",
    attachments,
  );
  assert.equal(response.status, 302, await response.clone().text());
  const id = response.headers
    .get("location")
    .match(/^\/materials\/([^?]+)/)?.[1];
  assert.ok(id);
  return id;
}

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  const testUri = mongoServer.getUri();
  process.env.MONGODB_URI = testUri;
  process.env.SESSION_SECRET = testSessionSecret;
  process.env.FIELD_ENCRYPTION_KEY = testEncryptionKey;
  process.env.UPLOAD_LOCAL_DIR = testUploadDir;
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
  await fs.rm(testUploadDir, { recursive: true, force: true });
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
  if (previousUploadDir === undefined) delete process.env.UPLOAD_LOCAL_DIR;
  else process.env.UPLOAD_LOCAL_DIR = previousUploadDir;
});

test("contributors create, list, edit, and delete only their own pending materials", async () => {
  const contributor = await createAccount("contributor");
  const cookie = await login(contributor);
  const beforeInvalidSubmit = await Material.countDocuments();
  const invalidFileType = await postMaterialUpload(
    cookie,
    { title: "Blocked executable", description: "Not a resource.", category: "Other" },
    "payload.exe",
    "application/octet-stream",
    "MZ executable",
  );
  assert.equal(invalidFileType.status, 400);
  const mismatchedSignature = await postMaterialUpload(
    cookie,
    { title: "Mismatched file", description: "Incorrect contents.", category: "Other" },
    "not-a-pdf.pdf",
    "application/pdf",
    "This is plain text, not a PDF.",
  );
  assert.equal(mismatchedSignature.status, 400);
  const oversizedFile = await postMaterialUpload(
    cookie,
    { title: "Oversized file", description: "Too large.", category: "Other" },
    "oversized.pdf",
    "application/pdf",
    Buffer.alloc(20 * 1024 * 1024 + 1, 0x41),
  );
  assert.equal(oversizedFile.status, 413);
  const maxSizePdf = Buffer.alloc(20 * 1024 * 1024, 0x41);
  Buffer.from("%PDF-1.7\n").copy(maxSizePdf);
  const aggregateLimit = await postMaterialUpload(
    cookie,
    { title: "Aggregate limit", description: "Combined files are too large.", category: "Other" },
    "main.pdf",
    "application/pdf",
    maxSizePdf,
    [
      { filename: "attachment-a.pdf", mimeType: "application/pdf", bytes: maxSizePdf },
      { filename: "attachment-b.pdf", mimeType: "application/pdf", bytes: "%PDF-1.7\nSmall extra file" },
    ],
  );
  assert.equal(aggregateLimit.status, 413);
  const invalidSubmit = await postForm(
    "/materials",
    {
      title: "",
      description: "Missing a title and category.",
      category: "",
    },
    cookie,
  );
  assert.equal(invalidSubmit.status, 400);
  assert.equal(await Material.countDocuments(), beforeInvalidSubmit);

  const materialId = await submitMaterial(cookie, {
    title: "Garden Planning Basics",
    description: "A guide to planning a small community garden.",
    category: "Gardening",
    confidentialNotes: "Confidential: learner requests large-print handouts.",
    status: "approved",
  }, [{ filename: "supporting-notes.pdf", mimeType: "application/pdf", bytes: "%PDF-1.7\nSupporting notes" }]);

  let material = await Material.findById(materialId);
  assert.equal(material.status, "pending");
  assert.ok(material.primaryFile.storageKey);
  assert.equal(material.primaryFile.storageProvider, "local");
  assert.equal(material.supportingAttachments.length, 1);
  assert.equal(material.supportingAttachments[0].originalName, "supporting-notes.pdf");
  const editPage = await fetch(baseUrl + `/materials/${materialId}/edit`, {
    headers: { Cookie: cookie },
  });
  assert.equal(editPage.status, 200);
  assert.match(await editPage.text(), /Remove attachment/);
  assert.equal(
    material.contributor.toString(),
    (await User.findOne({ email: contributor.email }))._id.toString(),
  );
  const storedMaterial = await Material.findById(materialId)
    .select("+confidentialNotes")
    .lean();
  assert.ok(storedMaterial.confidentialNotes.iv);
  assert.ok(storedMaterial.confidentialNotes.authTag);
  assert.notEqual(
    storedMaterial.confidentialNotes.ciphertext,
    "Confidential: learner requests large-print handouts.",
  );
  assert.doesNotMatch(
    JSON.stringify(storedMaterial.confidentialNotes),
    /large-print handouts/,
  );
  assert.equal(
    decryptField(storedMaterial.confidentialNotes),
    "Confidential: learner requests large-print handouts.",
  );

  const list = await fetch(baseUrl + "/materials", {
    headers: { Cookie: cookie },
  });
  assert.equal(list.status, 200);
  const listHtml = await list.text();
  assert.match(listHtml, /Garden Planning Basics/);
  assert.doesNotMatch(listHtml, /large-print handouts/);

  const detail = await fetch(baseUrl + `/materials/${materialId}`, {
    headers: { Cookie: cookie },
  });
  assert.match(await detail.text(), /large-print handouts/);

  const edit = await postForm(
    `/materials/${materialId}/edit`,
    {
      title: "Updated Garden Planning Basics",
      description: "Updated details for community garden planning.",
      category: "Gardening",
      confidentialNotes: "Confidential: updated accommodation note.",
    },
    cookie,
  );
  assert.equal(edit.status, 302);
  material = await Material.findById(materialId);
  assert.equal(material.title, "Updated Garden Planning Basics");
  const updatedEncryptedNotes = await Material.findById(materialId)
    .select("+confidentialNotes")
    .lean();
  assert.equal(
    decryptField(updatedEncryptedNotes.confidentialNotes),
    "Confidential: updated accommodation note.",
  );

  const otherContributor = await createAccount("contributor");
  const otherCookie = await login(otherContributor);
  const anonymousDetail = await fetch(baseUrl + `/materials/${materialId}`, {
    redirect: "manual",
  });
  assert.equal(anonymousDetail.status, 302);
  assert.equal(anonymousDetail.headers.get("location"), "/login");

  const privateDetail = await fetch(baseUrl + `/materials/${materialId}`, {
    headers: { Cookie: otherCookie },
    redirect: "manual",
  });
  assert.equal(privateDetail.status, 404);
  assert.doesNotMatch(
    await privateDetail.text(),
    /large-print handouts|updated accommodation note/,
  );

  const admin = await createAccount("admin");
  const adminCookie = await login(admin);
  const adminDetail = await fetch(baseUrl + `/materials/${materialId}`, {
    headers: { Cookie: adminCookie },
  });
  assert.match(await adminDetail.text(), /updated accommodation note/);

  const currentMaterial = await Material.findById(materialId);
  const attachment = currentMaterial.supportingAttachments[0];
  const primaryPath = path.join(testUploadDir, currentMaterial.primaryFile.storageKey);
  const attachmentPath = path.join(testUploadDir, attachment.storageKey);
  const forbiddenAttachmentRemoval = await postForm(
    `/materials/${materialId}/attachments/${attachment._id}/delete`,
    {},
    otherCookie,
  );
  assert.equal(forbiddenAttachmentRemoval.status, 404);
  const attachmentRemoval = await postForm(
    `/materials/${materialId}/attachments/${attachment._id}/delete`,
    {},
    cookie,
  );
  assert.equal(attachmentRemoval.status, 302);
  material = await Material.findById(materialId);
  assert.equal(material.supportingAttachments.length, 0);
  await assert.rejects(fs.access(attachmentPath));
  await fs.access(primaryPath);

  const forbiddenEdit = await postForm(
    `/materials/${materialId}/edit`,
    {
      title: "Attempted takeover",
      description: "This should not be saved.",
      category: "Gardening",
    },
    otherCookie,
  );
  assert.equal(forbiddenEdit.status, 404);
  const forbiddenDelete = await postForm(
    `/materials/${materialId}/delete`,
    {},
    otherCookie,
  );
  assert.equal(forbiddenDelete.status, 404);
  assert.equal(
    (await Material.findById(materialId)).title,
    "Updated Garden Planning Basics",
  );

  const deletion = await postForm(
    `/materials/${materialId}/delete`,
    {},
    cookie,
  );
  assert.equal(deletion.status, 302);
  assert.equal(await Material.findById(materialId), null);
});

test("owners can delete materials in every status and admins can delete another user's material", async () => {
  const owner = await createAccount("contributor");
  const ownerCookie = await login(owner);
  const otherContributor = await createAccount("contributor");
  const otherCookie = await login(otherContributor);
  const admin = await createAccount("admin");
  const adminCookie = await login(admin);
  const cases = [
    ["pending", null],
    ["approved", "approved"],
    ["rejected", "rejected"],
    ["revision_requested", "revision_requested"],
  ];

  for (const [status, decision] of cases) {
    const materialId = await submitMaterial(ownerCookie, {
      title: `Delete ${status} ${crypto.randomUUID()}`,
      description: `Owner deletion test for ${status}.`,
      category: "Deletion tests",
    });
    if (decision) {
      const moderation = await postForm(
        `/materials/${materialId}/review`,
        { decision, comment: decision === "approved" ? "Ready to share." : "Please review this decision." },
        adminCookie,
      );
      assert.equal(moderation.status, 302);
    }

    const material = await Material.findById(materialId);
    assert.equal(material.status, status);
    const filePath = path.join(testUploadDir, material.primaryFile.storageKey);
    const ownerDetail = await fetch(baseUrl + `/materials/${materialId}`, {
      headers: { Cookie: ownerCookie },
    });
    const ownerHtml = await ownerDetail.text();
    assert.equal(ownerDetail.status, 200);
    assert.match(ownerHtml, /Delete material/);
    assert.match(ownerHtml, /Delete this material and its uploaded files/);

    const denied = await postForm(`/materials/${materialId}/delete`, {}, otherCookie);
    assert.equal(denied.status, 404);
    assert.ok(await Material.findById(materialId));
    assert.equal(await Review.countDocuments({ material: materialId }), decision ? 1 : 0);

    const deletion = await postForm(`/materials/${materialId}/delete`, {}, ownerCookie);
    assert.equal(deletion.status, 302);
    assert.equal(await Material.findById(materialId), null);
    assert.equal(await Review.countDocuments({ material: materialId }), 0);
    await assert.rejects(fs.access(filePath));
  }

  const adminTargetId = await submitMaterial(ownerCookie, {
    title: `Admin deletion ${crypto.randomUUID()}`,
    description: "An administrator can remove this record.",
    category: "Deletion tests",
  });
  const adminTargetApproval = await postForm(
    `/materials/${adminTargetId}/review`,
    { decision: "approved", comment: "Approved before admin deletion." },
    adminCookie,
  );
  assert.equal(adminTargetApproval.status, 302);
  const adminTargetDetail = await fetch(baseUrl + `/materials/${adminTargetId}`, {
    headers: { Cookie: adminCookie },
  });
  assert.match(await adminTargetDetail.text(), /Delete material/);
  const adminDeletion = await postForm(`/materials/${adminTargetId}/delete`, {}, adminCookie);
  assert.equal(adminDeletion.status, 302);
  assert.equal(await Material.findById(adminTargetId), null);
  assert.equal(await Review.countDocuments({ material: adminTargetId }), 0);
});

test("admins moderate, reject, and request revisions with populated review history", async () => {
  const contributor = await createAccount("contributor");
  const contributorCookie = await login(contributor);
  const admin = await createAccount("admin");
  const adminCookie = await login(admin);

  const revisionId = await submitMaterial(contributorCookie, {
    title: "Water Conservation Lesson",
    description: "A lesson about saving water.",
    category: "Science",
  });

  const adminList = await fetch(baseUrl + "/materials", {
    headers: { Cookie: adminCookie },
  });
  assert.equal(adminList.status, 200);
  assert.match(await adminList.text(), new RegExp(contributor.name));

  const unauthorizedModeration = await postForm(
    `/materials/${revisionId}/review`,
    {
      decision: "approved",
      comment: "Not an admin.",
    },
    contributorCookie,
  );
  assert.equal(unauthorizedModeration.status, 403);

  const commentRequired = await postForm(
    `/materials/${revisionId}/review`,
    { decision: "revision_requested", comment: "" },
    adminCookie,
  );
  assert.equal(commentRequired.status, 400);
  assert.equal((await Material.findById(revisionId)).status, "pending");

  const revisionRequest = await postForm(
    `/materials/${revisionId}/review`,
    {
      decision: "revision_requested",
      comment: "Please add a short activity for learners.",
    },
    adminCookie,
  );
  assert.equal(revisionRequest.status, 302);
  assert.equal(
    (await Material.findById(revisionId)).status,
    "revision_requested",
  );

  const review = await Review.findOne({ material: revisionId })
    .populate("reviewer", "name")
    .populate("material", "title");
  assert.equal(review.reviewer.name, admin.name);
  assert.equal(review.material.title, "Water Conservation Lesson");

  const detail = await fetch(baseUrl + `/materials/${revisionId}`, {
    headers: { Cookie: contributorCookie },
  });
  const detailHtml = await detail.text();
  assert.equal(detail.status, 200);
  assert.match(detailHtml, new RegExp(contributor.name));
  assert.match(detailHtml, /Please add a short activity for learners/);
  assert.match(detailHtml, new RegExp(admin.name));

  const unauthorizedContributor = await createAccount("contributor");
  const unauthorizedCookie = await login(unauthorizedContributor);
  const forbiddenDelete = await postForm(
    `/materials/${revisionId}/delete`,
    {},
    unauthorizedCookie,
  );
  assert.equal(forbiddenDelete.status, 404);
  const resubmission = await postForm(
    `/materials/${revisionId}/edit`,
    {
      title: "Water Conservation Lesson Updated",
      description: "A lesson with an activity for learners.",
      category: "Science",
    },
    contributorCookie,
  );
  assert.equal(resubmission.status, 302);
  assert.equal((await Material.findById(revisionId)).status, "pending");
  assert.equal(await Review.countDocuments({ material: revisionId }), 1);

  const approval = await postForm(
    `/materials/${revisionId}/review`,
    {
      decision: "approved",
      comment: "Looks good.",
    },
    adminCookie,
  );
  assert.equal(approval.status, 302);
  assert.equal((await Material.findById(revisionId)).status, "approved");
  assert.equal(await Review.countDocuments({ material: revisionId }), 2);

  const approvedEdit = await postForm(
    `/materials/${revisionId}/edit`,
    {
      title: "Not editable after approval",
      description: "This should not be accepted.",
      category: "Science",
    },
    contributorCookie,
  );
  assert.equal(approvedEdit.status, 302);
  assert.equal((await Material.findById(revisionId)).status, "pending");
  const resubmittedPendingDelete = await postForm(
    `/materials/${revisionId}/delete`,
    {},
    contributorCookie,
  );
  assert.equal(resubmittedPendingDelete.status, 302);
  assert.equal(await Material.findById(revisionId), null);

  const rejectedId = await submitMaterial(contributorCookie, {
    title: "Unsafe Example",
    description: "A different material for testing rejection.",
    category: "Science",
  });
  const rejectionCommentRequired = await postForm(
    `/materials/${rejectedId}/review`,
    { decision: "rejected", comment: "" },
    adminCookie,
  );
  assert.equal(rejectionCommentRequired.status, 400);
  const rejection = await postForm(
    `/materials/${rejectedId}/review`,
    {
      decision: "rejected",
      comment: "Please use a safer example.",
    },
    adminCookie,
  );
  assert.equal(rejection.status, 302);
  assert.equal((await Material.findById(rejectedId)).status, "rejected");
});

test("shared library exposes only approved materials and hides notes and reviews from other contributors", async () => {
  const contributorA = await createAccount("contributor");
  const cookieA = await login(contributorA);
  const contributorB = await createAccount("contributor");
  const cookieB = await login(contributorB);
  const admin = await createAccount("admin");
  const adminCookie = await login(admin);
  const marker = `Shared Library ${crypto.randomUUID()}`;

  const approvedCandidateId = await submitMaterial(cookieA, {
    title: `${marker} approved candidate`,
    description: "A public learning resource for the shared library.",
    category: "Shared Learning",
    subject: "Science",
    gradeLevel: "Grade 4",
    resourceType: "Worksheet",
    confidentialNotes: "PRIVATE NOTE MUST NEVER BE SHARED",
  }, [{ filename: "review-attachment.pdf", mimeType: "application/pdf", bytes: "%PDF-1.7\nReview attachment" }]);
  const pendingFile = await Material.findById(approvedCandidateId);
  const fileRoute = `/materials/${approvedCandidateId}/files/${pendingFile.primaryFile._id}`;
  const pendingFileFromB = await fetch(baseUrl + `${fileRoute}/download`, {
    headers: { Cookie: cookieB },
    redirect: "manual",
  });
  assert.equal(pendingFileFromB.status, 404);
  const pendingFileFromAdmin = await fetch(baseUrl + `${fileRoute}/preview`, {
    headers: { Cookie: adminCookie },
  });
  assert.equal(pendingFileFromAdmin.status, 200);
  assert.equal(await pendingFileFromAdmin.text(), "%PDF-1.7\nTest learning resource");
  const missingModerationComment = await postForm(
    `/materials/${approvedCandidateId}/review`,
    { decision: "rejected", comment: "" },
    adminCookie,
  );
  assert.equal(missingModerationComment.status, 400);
  assert.match(await missingModerationComment.text(), /review-attachment\.pdf/);
  const supportingFileId = pendingFile.supportingAttachments[0]._id;
  const forbiddenSupportingRemoval = await postForm(
    `/materials/${approvedCandidateId}/attachments/${supportingFileId}/delete`,
    {},
    cookieB,
  );
  assert.equal(forbiddenSupportingRemoval.status, 404);
  const adminSupportingRemoval = await postForm(
    `/materials/${approvedCandidateId}/attachments/${supportingFileId}/delete`,
    {},
    adminCookie,
  );
  assert.equal(adminSupportingRemoval.status, 302);
  assert.equal((await Material.findById(approvedCandidateId)).supportingAttachments.length, 0);
  const rejectedId = await submitMaterial(cookieA, {
    title: `${marker} rejected candidate`,
    description: "This should remain private after rejection.",
    category: "Shared Learning",
  });
  const revisionId = await submitMaterial(cookieA, {
    title: `${marker} revision candidate`,
    description: "This should remain private while revisions are requested.",
    category: "Shared Learning",
  });

  const pendingLibrary = await fetch(
    baseUrl + `/library?q=${encodeURIComponent(marker)}`,
    { headers: { Cookie: cookieB } },
  );
  assert.match(await pendingLibrary.text(), /No materials found/);
  const pendingDetail = await fetch(
    baseUrl + `/materials/${approvedCandidateId}`,
    { headers: { Cookie: cookieB }, redirect: "manual" },
  );
  assert.equal(pendingDetail.status, 404);
  const mySubmissions = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(marker)}`,
    { headers: { Cookie: cookieB } },
  );
  assert.match(await mySubmissions.text(), /No materials found/);

  const rejected = await postForm(
    `/materials/${rejectedId}/review`,
    { decision: "rejected", comment: "Rejection comment is private." },
    adminCookie,
  );
  const revision = await postForm(
    `/materials/${revisionId}/review`,
    { decision: "revision_requested", comment: "Revision comment is private." },
    adminCookie,
  );
  assert.equal(rejected.status, 302);
  assert.equal(revision.status, 302);

  const rejectedDetail = await fetch(baseUrl + `/materials/${rejectedId}`, {
    headers: { Cookie: cookieB },
    redirect: "manual",
  });
  const revisionDetail = await fetch(baseUrl + `/materials/${revisionId}`, {
    headers: { Cookie: cookieB },
    redirect: "manual",
  });
  assert.equal(rejectedDetail.status, 404);
  assert.equal(revisionDetail.status, 404);

  const approval = await postForm(
    `/materials/${approvedCandidateId}/review`,
    { decision: "approved", comment: "Approval comment remains private." },
    adminCookie,
  );
  assert.equal(approval.status, 302);
  assert.equal(
    (await Material.findById(approvedCandidateId)).status,
    "approved",
  );
  const approvedFileFromB = await fetch(baseUrl + `${fileRoute}/download`, {
    headers: { Cookie: cookieB },
  });
  assert.equal(approvedFileFromB.status, 200);
  assert.match(approvedFileFromB.headers.get("content-disposition"), /attachment/);
  assert.equal(await approvedFileFromB.text(), "%PDF-1.7\nTest learning resource");

  const libraryResponse = await fetch(
    baseUrl + `/library?q=${encodeURIComponent(marker)}&subject=Science&gradeLevel=Grade%204&resourceType=Worksheet`,
    { headers: { Cookie: cookieB } },
  );
  const libraryHtml = await libraryResponse.text();
  assert.equal(libraryResponse.status, 200);
  assert.match(libraryHtml, /Materials Library/);
  assert.match(libraryHtml, /approved candidate/);
  assert.match(libraryHtml, new RegExp(contributorA.name));
  assert.match(libraryHtml, /Published:/);
  assert.match(libraryHtml, /Main file: PDF/);
  assert.match(libraryHtml, /Preview/);
  assert.match(libraryHtml, /Download/);
  assert.match(libraryHtml, /btn btn-outline-secondary" href="\/library">Clear/);
  assert.doesNotMatch(libraryHtml, /rejected candidate|revision candidate/);
  assert.doesNotMatch(libraryHtml, /PRIVATE NOTE MUST NEVER BE SHARED/);

  const filteredLibrary = await fetch(
    baseUrl + `/library?q=${encodeURIComponent(marker)}&subject=Science&gradeLevel=Grade%204&resourceType=Worksheet`,
    { headers: { Cookie: cookieB } },
  );
  assert.match(await filteredLibrary.text(), /approved candidate/);
  const emptyFilteredLibrary = await fetch(
    baseUrl + `/library?subject=Science&gradeLevel=Grade%204&resourceType=Assessment`,
    { headers: { Cookie: cookieB } },
  );
  assert.match(await emptyFilteredLibrary.text(), /Try changing or clearing the selected filters/);

  const sharedDetail = await fetch(
    baseUrl + `/materials/${approvedCandidateId}`,
    { headers: { Cookie: cookieB } },
  );
  const sharedDetailHtml = await sharedDetail.text();
  assert.equal(sharedDetail.status, 200);
  assert.match(sharedDetailHtml, /Shared Learning/);
  assert.match(sharedDetailHtml, new RegExp(contributorA.name));
  assert.match(sharedDetailHtml, /Approved for the Materials Library/);
  assert.doesNotMatch(sharedDetailHtml, /PRIVATE NOTE MUST NEVER BE SHARED/);
  assert.doesNotMatch(sharedDetailHtml, /Approval comment remains private/);
  assert.doesNotMatch(sharedDetailHtml, /Edit material|Delete material/);

  const otherContributorEdit = await postForm(
    `/materials/${approvedCandidateId}/edit`,
    {
      title: "Unauthorized changed title",
      description: "Unauthorised edit.",
      category: "Shared Learning",
    },
    cookieB,
  );
  const otherContributorDelete = await postForm(
    `/materials/${approvedCandidateId}/delete`,
    {},
    cookieB,
  );
  assert.equal(otherContributorEdit.status, 404);
  assert.equal(otherContributorDelete.status, 404);

  const resubmission = await postForm(
    `/materials/${approvedCandidateId}/edit`,
    {
      title: `${marker} updated candidate`,
      description: "Updated content awaiting a new moderation decision.",
      category: "Shared Learning",
      confidentialNotes: "PRIVATE NOTE MUST NEVER BE SHARED",
    },
    cookieA,
  );
  assert.equal(resubmission.status, 302);
  assert.equal(
    (await Material.findById(approvedCandidateId)).status,
    "pending",
  );
  const hiddenUntilReapproved = await fetch(
    baseUrl + `/library?q=${encodeURIComponent(marker)}`,
    { headers: { Cookie: cookieB } },
  );
  const hiddenUntilReapprovedHtml = await hiddenUntilReapproved.text();
  assert.doesNotMatch(hiddenUntilReapprovedHtml, /updated candidate/);
  assert.match(hiddenUntilReapprovedHtml, /No materials found/);

  const secondApproval = await postForm(
    `/materials/${approvedCandidateId}/review`,
    { decision: "approved", comment: "Second approval stays private." },
    adminCookie,
  );
  assert.equal(secondApproval.status, 302);
  const republishedLibrary = await fetch(
    baseUrl + `/library?q=${encodeURIComponent(marker)}`,
    { headers: { Cookie: cookieB } },
  );
  assert.match(await republishedLibrary.text(), /updated candidate/);

  const ownPrivateDetail = await fetch(
    baseUrl + `/materials/${approvedCandidateId}`,
    { headers: { Cookie: cookieA } },
  );
  const ownPrivateHtml = await ownPrivateDetail.text();
  assert.match(ownPrivateHtml, /PRIVATE NOTE MUST NEVER BE SHARED/);
  assert.match(ownPrivateHtml, /Second approval stays private/);

  const adminAllSubmissions = await fetch(
    baseUrl + `/materials?q=${encodeURIComponent(marker)}`,
    { headers: { Cookie: adminCookie } },
  );
  const adminSubmissionsHtml = await adminAllSubmissions.text();
  assert.match(adminSubmissionsHtml, /rejected candidate/);
  assert.match(adminSubmissionsHtml, /revision candidate/);
  const moderationQueue = await fetch(baseUrl + "/moderation", {
    headers: { Cookie: adminCookie },
    redirect: "manual",
  });
  assert.equal(moderationQueue.status, 302);
  assert.equal(
    moderationQueue.headers.get("location"),
    "/materials?status=pending",
  );

  const contributorsPage = await fetch(baseUrl + "/contributors", {
    headers: { Cookie: adminCookie },
  });
  assert.equal(contributorsPage.status, 200);
  assert.match(await contributorsPage.text(), new RegExp(contributorA.email));
  const forbiddenContributorsPage = await fetch(baseUrl + "/contributors", {
    headers: { Cookie: cookieB },
  });
  assert.equal(forbiddenContributorsPage.status, 403);
  const accountPage = await fetch(baseUrl + "/account", {
    headers: { Cookie: cookieB },
  });
  assert.equal(accountPage.status, 200);
});

test("material search and category filters respect contributor scope and admins see all", async () => {
  const contributor = await createAccount("contributor");
  const contributorCookie = await login(contributor);
  const otherContributor = await createAccount("contributor");
  const otherCookie = await login(otherContributor);
  const admin = await createAccount("admin");
  const adminCookie = await login(admin);

  await submitMaterial(contributorCookie, {
    title: "Solar Energy Basics",
    description: "A beginner lesson about solar panels.",
    category: "Science",
  });
  await submitMaterial(contributorCookie, {
    title: "Community Garden Plan",
    description: "A local growing guide.",
    category: "Community",
  });
  await submitMaterial(otherCookie, {
    title: "Solar Cooking Guide",
    description: "A separate contributor explains solar cooking.",
    category: "Science",
  });

  const contributorResults = await fetch(
    baseUrl + "/materials?q=solar&category=Science",
    { headers: { Cookie: contributorCookie } },
  );
  const contributorHtml = await contributorResults.text();
  assert.equal(contributorResults.status, 200);
  assert.match(contributorHtml, /Solar Energy Basics/);
  assert.doesNotMatch(contributorHtml, /Solar Cooking Guide/);
  assert.doesNotMatch(contributorHtml, /Community Garden Plan/);

  const adminResults = await fetch(
    baseUrl + "/materials?q=solar&category=Science",
    { headers: { Cookie: adminCookie } },
  );
  const adminHtml = await adminResults.text();
  assert.equal(adminResults.status, 200);
  assert.match(adminHtml, /Solar Energy Basics/);
  assert.match(adminHtml, /Solar Cooking Guide/);
  assert.doesNotMatch(adminHtml, /Community Garden Plan/);
});

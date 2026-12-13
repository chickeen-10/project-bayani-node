// Fictional fixtures for manual development use. This file is not imported by the app.
// Materials reference contributors by email; reviews reference materials by title and
// reviewers by email so a manual seed script can resolve the ObjectId relationships.

const users = [
  {
    name: "Maya Santos",
    email: "maya.santos@example.test",
    role: "contributor",
  },
  { name: "Noah Reyes", email: "noah.reyes@example.test", role: "admin" },
];

const materials = [
  {
    title: "Growing a Community Garden",
    description:
      "A practical fictional guide to planning a small shared garden.",
    category: "Community Learning",
    contributorEmail: "maya.santos@example.test",
  },
];

const reviews = [
  {
    materialTitle: "Growing a Community Garden",
    reviewerEmail: "noah.reyes@example.test",
    decision: "revision_requested",
    comment:
      "Please add a short section about maintaining the garden together.",
  },
];

module.exports = { users, materials, reviews };

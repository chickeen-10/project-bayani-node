// Fictional fixtures used only by the explicit `npm run seed:demo` command.

const users = [
  {
    name: "Maya Santos",
    email: "maya.santos@example.test",
    role: "contributor",
  },
];

const materials = [
  {
    title: "Growing a Community Garden",
    description:
      "A practical fictional guide to planning a small shared garden.",
    category: "Community Learning",
    subject: "Science",
    gradeLevel: "Grade 5",
    resourceType: "Activity",
    learningObjective: "Plan a shared garden and explain how plants meet their needs.",
    contributorEmail: "maya.santos@example.test",
  },
  {
    title: "Community Water Conservation",
    description:
      "A fictional classroom activity about saving water at home and at school.",
    category: "Environmental Learning",
    subject: "Science",
    gradeLevel: "Grade 6",
    resourceType: "Worksheet",
    learningObjective: "Identify practical ways to conserve water in the community.",
    contributorEmail: "maya.santos@example.test",
  },
];

const reviews = [
  {
    materialTitle: "Growing a Community Garden",
    decision: "revision_requested",
    comment:
      "Please add a short section about maintaining the garden together.",
  },
  {
    materialTitle: "Community Water Conservation",
    decision: "approved",
    comment: "Ready to share with the learning community.",
  },
];

module.exports = { users, materials, reviews };

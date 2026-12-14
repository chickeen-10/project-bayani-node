# Project Bayani

Project Bayani is a Node.js learning materials sharing application. Contributors submit resources for review; approved resources appear in the shared library. Administrators manage accounts and moderate submissions.

## Requirements

- Node.js 20 or newer
- MongoDB (MongoDB Atlas is supported)
- Cloudinary credentials for production file storage

## Local setup

1. Install dependencies with `npm install`.
2. Copy `.env.example` to `.env` and set `MONGODB_URI` to a development database.
3. Generate independent random values for `SESSION_SECRET` and `FIELD_ENCRYPTION_KEY`. The session secret must be at least 32 characters. The encryption key must be exactly 64 hexadecimal characters (32 bytes). For example, generate a key with `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.
4. Start the application with `npm start`; it listens on `PORT` (3000 by default).

Keep `.env` private. Never put production credentials in source control. The local file directory defaults to `uploads-private/`, which is ignored by Git and is not served as static content. `UPLOAD_LOCAL_DIR` can point local development storage elsewhere.

## First administrator

On a fresh database, run `npm run admin:create` in an interactive terminal. The command asks for a name and email, then prompts for the password without displaying it. It creates an active administrator only when no administrator account exists. It does not create an HTTP endpoint. Public registration always creates contributor accounts.

Do this once for the intended database. To add further administrators later, an existing administrator can promote a contributor from the Contributors page. Disabled administrators still count as existing administrators for bootstrap purposes.

## Optional fictional demo data

The app does not insert demo data at startup. For a disposable development or presentation database, run `npm run seed:demo`. The command refuses `NODE_ENV=production`, displays the connected database name, and requires you to type that name before it writes data. It requires an active administrator. If the fictional contributor does not exist, it asks for a password privately.

The seed is idempotent by fixture email/title. It creates Maya Santos and two fictional materials: one approved and one awaiting revision. Do not point this command at a database containing records you do not intend to seed; use a dedicated demo database.

## Main features

- Contributor registration, sign-in, sign-out, account page, and dashboard.
- Material create, read, update, and owner-only deletion while pending.
- One main file plus up to five supporting attachments. Allowed formats: PDF, DOC/DOCX, PPT/PPTX, XLS/XLSX, JPG/JPEG, and PNG.
- 20 MB maximum per file, 40 MB combined file content per request, and a 30-upload-per-15-minute per-process rate limit.
- Private file previews for PDF and image files, with authenticated downloads for all allowed formats.
- Search, subject/grade/category/resource filters, sort order, and pagination.
- Admin moderation: approve, reject with a comment, or request revision with a comment.
- Admin role and account activation management, with last-active-admin protection.
- AES-256-GCM encryption for confidential material notes.

## Collections and relationships

- **User** stores contributors and admins. `Material.contributor` references a user.
- **Material** stores the learning resource information, moderation status, file references, and encrypted notes. Its virtual `reviews` relationship references reviews by material ID.
- **Review** references a material and the admin reviewer. Reviews keep moderation history.
- **Session** is managed by `connect-mongo` in MongoDB.

File contents are stored outside MongoDB. Local development uses private local files. Production uses authenticated Cloudinary raw storage; the app proxies file access through authorization-checked routes.

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `PORT` | No | HTTP port; defaults to `3000`. |
| `MONGODB_URI` | Yes | MongoDB connection string for app data and sessions. |
| `SESSION_SECRET` | Yes | Express session signing secret, at least 32 characters. |
| `FIELD_ENCRYPTION_KEY` | Yes | 64 hex characters representing a 32-byte AES key. |
| `UPLOAD_LOCAL_DIR` | No | Local development upload directory; defaults to `uploads-private/`. |
| `CLOUDINARY_CLOUD_NAME` | Production | Cloudinary cloud name. |
| `CLOUDINARY_API_KEY` | Production | Cloudinary API key. |
| `CLOUDINARY_API_SECRET` | Production | Cloudinary API secret. |

Do not use local disk storage for permanent production uploads on an ephemeral host. Configure all three Cloudinary variables before starting with `NODE_ENV=production`; the app fails startup if they are missing.

## Tests

Run `npm test` (the script runs `node --test`). Tests use MongoMemoryServer and temporary local upload storage; they do not write to the configured Atlas database. The production-session test uses placeholder Cloudinary settings only to exercise startup configuration and does not verify real Cloudinary transfers.

## Deployment notes

1. Provision a MongoDB Atlas database and restrict network access to the deployment environment.
2. Set `MONGODB_URI`, a unique `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, and all Cloudinary variables in the hosting platform's secret environment settings.
3. Set `NODE_ENV=production` and start with `npm start`.
4. Terminate HTTPS at the hosting platform or trusted reverse proxy. Production Express trusts one proxy hop and sets Secure session cookies; configure exactly one trusted proxy hop.
5. Configure the platform health check to request `/health`; it returns `200` when Mongoose is connected and `503` otherwise.
6. Create the first administrator interactively against the intended database before opening registration to users.
7. Do not run `npm run seed:demo` against production.

Cloudinary upload, retrieval, deletion, and failure handling still require verification with a nonproduction Cloudinary account before relying on the production storage path.

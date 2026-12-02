# Application Templates & Deployment Blueprints

ClareOS **Application Templates & Deployment Blueprints** let teams standardize Worker applications using either curated built-in templates or organization-specific templates derived from existing applications.

## Built-in vs. Organization Templates

- **Built-in Templates**: Maintained blueprints included with ClareOS (REST API + D1, Full-Stack Asset Portal with R2 + KV, Async Queue Worker, Scheduled Webhook Processor, and Stateless Edge Microservice). Built-in templates cannot be modified directly or deleted; duplicate any built-in template to customize it for your organization.
- **Organization Templates**: Created either from scratch (validated blueprint JSON) or safely derived from any existing application in **Sites & Apps**.

## Secret Safety & Resource Isolation Guarantees

1. **Zero Secret Copying**: Encrypted `secret_text` values, API tokens, GitHub tokens, and webhook secrets are **never** copied into templates, exports, diffs, API responses, or audit logs. Secrets are represented strictly as named declarations (`secretDeclarations`) and must be entered separately when creating an application.
2. **No Hardcoded Production Identifiers**: Blueprint validation rejects embedded credentials, hardcoded `account_id` or `zone_id` fields, `unsafe` Wrangler blocks, duplicate binding names, and hardcoded D1/KV UUIDs.
3. **Collision Detection & Explicit Reuse Approval**: During application creation, ClareOS compares proposed D1/KV/R2/Queue names against connected Cloudflare inventory and existing projects. Reusing an existing resource requires explicit user approval (`approvedUseExisting`).
4. **Partial Provisioning Recovery**: Resources created before a mid-run provisioning failure remain recorded in ClareOS inventory for safe retry; shared or pre-existing resources are never deleted on failure.
5. **Preview Environment Compatibility**: Applications created from templates integrate directly with [Sites & Apps](./projects.md) and isolated Preview Environments without weakening production script or resource isolation.

## Immutable Versioning & 3-Way Template Updates

- Editing an organization template publishes a **new immutable version** (`v2`, `v3`, etc.). Existing applications stay pinned to the template version they were created from (`v1`) and continue functioning uninterrupted.
- To upgrade an existing application, open the app's **Template & Updates** tab inside **Sites & Apps** to inspect a 3-way comparison (creation version vs. target version vs. live app configuration):
  - **Safe Additions & Updates**: Non-conflicting additions/updates are highlighted for review.
  - **App Customizations**: Changes made on the application itself are preserved.
  - **Conflicts**: Require explicit selection (`Keep Application Value` or `Accept Template Value`) before applying.
- Template updates are **never applied automatically**, and existing application secrets and provisioned D1/KV/R2/Queue resource IDs are always preserved.

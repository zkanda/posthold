# Stalwart's Enterprise features in its web UI

Investigated 18 December 2026, against Stalwart v1.3.1 (`711a433`) and its web
UI v2.3.1. Question: can Posthold hide the paid features so admins don't click
into dead ends?

**Short answer:** not cleanly, today. Stalwart doesn't offer a switch, and its UI
already locks these pages instead of letting you into them. Every way Posthold
could hide them costs more than the problem is worth. Ask upstream for a switch.

Paths below are relative to the Stalwart checkout
(`~/.cargo/git/checkouts/stalwart-*/711a433/`) or to the web UI repository
(`webui/`, tag `v2.3.1`).

## Where the UI comes from

- The web UI is a separate project: <https://github.com/stalwartlabs/webui>,
  TypeScript/React, licensed `AGPL-3.0-only OR LicenseRef-SEL`. The Enterprise
  pages live in SEL-only files (`webui/src/extensions/pages.sel.ts`).
- It isn't built into the binary. On first start Stalwart creates an
  `x:Application` that downloads
  `https://github.com/stalwartlabs/webui/releases/download/v2/webui.zip` and
  serves it at `/admin` and `/account`
  (`crates/common/src/manager/defaults.rs:57-75`). The `v2` release asset gets
  replaced on every 2.x release; it was last replaced on 16 December 2026, which
  makes it v2.3.1. Stalwart accepts any bundle with major version 2
  (`crates/common/src/manager/application.rs:741`).
- The UI hardcodes nothing. It reads two things from the server
  (`webui/src/services/jmap/client.ts:356-369`):
  - `/api/schema`: every object, field, form and menu. The binary embeds
    `resources/schema/schema.json.gz` when built with the `enterprise` feature,
    and `schema_oss.json.gz` when built without it
    (`crates/http/src/api/mod.rs:172-204`).
  - `/api/account`: the user's permissions and an `edition`, which is
    `enterprise` with a valid license, `community` without one, and `oss` in a
    build without the feature (`crates/http/src/auth/permissions.rs:38-50`).

## What's paid in 1.3.1

Stalwart's own list: <https://stalw.art/compare/> and <https://stalw.art/enterprise/>.

In the code, the registry marks them `#[cfg(feature = "enterprise")]`. Object
types (`crates/registry/src/schema/properties.rs:218-396`): `AiModel`, `Alert`,
`ArchivedItem`, `Enterprise`, `MessagingGateway`, `Metric`, `MetricsStore`,
`SpamAi`, `Tenant`, `Trace`, `TracingStore`.

The release binary is built with `enterprise` (default features in
`crates/main/Cargo.toml:54`; every release workflow passes it, `.github/workflows/ci.yml:361`).
Without a license, enterprise code switches itself off at run time with
`is_enterprise_edition()` (`crates/common/src/enterprise/mod.rs:251`). For
example, `x:ArchivedItem`, `x:Metric` and `x:Trace` answer "This feature is only
available in the Enterprise edition" (`crates/jmap/src/registry/mod.rs:24-41`).

The schema the release binary serves flags 10 objects and 137 fields as
`enterprise`. `schema_oss.json.gz` flags none. In the menus that is:

| Menu | Pages |
| --- | --- |
| Management | Dashboard (backed by `x:Metric`), Tenants, Inbound Delivery and Outbound Delivery (`x:Trace`), Live Tracing |
| Settings | Tracing Store, Metrics Store, AI Classifier, Alerts, Messaging Gateways, AI |
| Account | Archived Items |

Fields inside free pages are flagged too, for example:

- `memberTenantId` on most objects (domains, accounts, DKIM, DNS servers)
- `directoryId` and `allowScimProvisioning` on `x:Domain`: the three that
  `posthold check` lists
- every field of Branding
- the archive and metrics periods in Data Retention
- `readReplicas` on SQL stores
- the AI options of the spam classifier

## What the UI does with them

With `edition: community`, which is what Posthold's servers report:

- **Menu items stay, locked.** A page is visible when the user has its `Get`
  permission (`webui/src/lib/layout.ts:39-47`). It is locked when it's flagged
  enterprise and the edition is community (`webui/src/components/layout/useLayoutNavigation.ts:26`).
  Clicking a locked item opens an "Enterprise feature" upsell dialog instead of
  the page (`webui/src/components/layout/Sidebar.tsx:205-217`). Locked pages
  never open as a landing page (`webui/src/lib/layout.ts:107-117`), so `/admin`
  skips the Dashboard and opens on the Directory.
- **Fields stay, read-only**, with a lock icon: "This feature requires an
  Enterprise license" (`webui/src/components/forms/FieldRow.tsx:60-73, 107`).
- **"Try Enterprise"** sits in the account menu (`webui/src/components/layout/TopBar.tsx:173-180`).
- **The UI can hide them.** Forms take a `hideEnterprise` flag
  (`webui/src/components/forms/FieldRow.tsx:99`), but only the bootstrap wizard
  sets it (`webui/src/components/bootstrap/BootstrapWizard.tsx:296`). Neither the
  server nor any setting turns it on.
- With `edition: oss` and the OSS schema, none of this appears: no flagged
  objects, no lock icons, no upsell (`isCommunityEdition` matches `community` only,
  `webui/src/lib/permissions.ts:136`).

So these are mostly locked doors, not dead ends. The one way to reach an
Enterprise error is to call JMAP directly, as with `x:Trace/query`.

## What Stalwart allows

- **No setting.** Nothing in the registry hides Enterprise features. The only
  `hide*` settings are `hidePoweredBy` (itself Enterprise) and `hideHostEmail`
  (`crates/registry/src/schema/structs.rs:1065, 1479`).
- **A build feature, but no binaries.** Building without `enterprise` gives the
  clean OSS UI. But Stalwart publishes no such binary: every asset of v1.3.1 is
  built with it (<https://github.com/stalwartlabs/stalwart/releases/tag/v1.3.1>).
- **The two editions can't share data.** An OSS build writes
  `DATABASE_SCHEMA_VERSION | DATABASE_SCHEMA_OSS_FLAG`, and each edition refuses
  the other's store: "The data store was created by the Stalwart … edition and
  cannot be opened by this edition" (`crates/common/src/lib.rs:132-138`,
  `crates/common/src/manager/schema.rs:32-38`).

## Options for Posthold

| Option | What it does | Cost | Verdict |
| --- | --- | --- | --- |
| 1. Do nothing; say so in the guide | Admins see lock icons and one upsell | One guide paragraph | **Recommended now** |
| 2. Ask upstream for a switch | Stalwart drives the existing `hideEnterprise`, and hides locked menu items and "Try Enterprise", from a setting (for example on `x:SystemSettings` or `x:Application`) | An issue on stalwartlabs/webui and stalwart. Once it ships, Posthold sets it in `apply` through the registry types | **Recommended**: the real fix, and it fits "Stalwart through its own types" |
| 3. Install an OSS build of Stalwart | Clean UI, `edition: oss` | Posthold builds, signs and hosts Stalwart itself: about 170 MB, RocksDB's C++ build, one Posthold release per Stalwart security fix. Existing servers can't open their data and need an export and import, mail.posthold.org included. Posthold's `check` and drift reporting change with the schema | No |
| 4. Take away the admin's Enterprise permissions | The UI hides a page when the user lacks its `Get` permission, so a role without `sysTraceGet`, `sysTenantGet`, `liveMetrics`, … loses those menu items | Posthold builds the registry without `enterprise`, so those `Permission` variants don't exist in its types: it would have to write raw strings, against "parse at the boundary". It changes the admin's real rights to hide UI. Fields stay locked and "Try Enterprise" stays. Upgrades can add new permissions | No |
| 5. Serve a patched UI bundle | Point `x:Application`'s `resourceUrl` at a Posthold-built `webui.zip` with `hideEnterprise` on and locked items filtered | A fork of a React app to rebuild for each webui release, with a Node build in Posthold's release (AGENTS.md: no Node or Python build). A second copy of Stalwart's UI. AGPL allows it if the source is published; the SEL-only files would have to be removed or left untouched | No |
| 6. Rewrite pages in `posthold serve` | Filter `/api/schema` and `/api/account` on the fly | Needs option B (`serve` decrypting the mail hostname), which isn't built. Rewriting the schema is a second renderer of Stalwart's format and breaks quietly when the schema changes | No, not even after B |

AGPL note: options 3 and 5 are allowed under the AGPL, as long as Posthold
publishes its source and doesn't compile SEL code. The licensing isn't the
obstacle; the cost of keeping up is.

## Posthold's own panel

Nothing in it points at an Enterprise page:

- `templates/panel/status.html:95-97` and `templates/panel/account.html` link to
  `/webmail`, `/users` and `/account`.
- `src/panel/http.rs:107-108` redirects those to Stalwart's `/webmail`, `/admin`
  and `/account`. `/admin` opens on the first page that isn't locked (Directory),
  not on the Dashboard.
- `x:Trace/query` isn't called anywhere in Posthold's code. The error in the
  brief came from a direct request.

## Recommendation

1. Add a short paragraph to `docs/guide.md`: in Stalwart's admin, items with a
   lock icon are Enterprise features; Posthold doesn't use them, and leaving
   them alone is safe.
2. Open an upstream request (webui and stalwart) for a setting that hides
   Enterprise items. The flag the UI needs exists already (`hideEnterprise`); it
   just needs to come from the server. When it ships, set it in `apply` through
   the registry types, and remove the guide paragraph.
3. Don't build Stalwart without `enterprise`, patch the UI bundle, or strip
   permissions.

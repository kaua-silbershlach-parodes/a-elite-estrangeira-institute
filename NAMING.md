# Naming Convention

- Product folder: snake_case, identical in live, native, migrations and test.
- Route: kebab-case.
- Module: PascalCase. WhatsApp and AI keep fixed capitalization.
- Table: prefixed with the product name.
- Migration file: date-prefixed, YYYYMMDD plus order block per product.
- Commit and document names: English, correct text, no emojis.
- One canonical name per product in every layer; divergence is a governance defect.

- Site shell file and module: `illuminati_site_*` / `IlluminatiSite*`,
  script `illuminati-site-*.js`. The application namespace, public
  routes, CSS classes, DOM ids, storage keys and JS globals keep their
  original names; renaming those is a visual or compatibility change,
  not a naming cleanup.
- Alert lifecycle: `state` is canonical, `status` is derived from it.

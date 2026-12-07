# Savoir Demo Estates (test site)

React Router v7 site prerendered to static HTML. It is the authorized test repository
for the Savoir SEO Audit + Fix acceptance test and contains seeded issues:

| Seeded issue | Where it comes from |
|---|---|
| Canonical and og:url on the wrong host | `app/lib/seo.ts` uses a stale staging origin instead of `SITE_URL` |
| Relative og:image | `app/lib/seo.ts` default image path |
| Broken internal link `/contact-us` | navigation in `app/root.tsx` |
| Sitemap lists `/old-listings` (404) and misses routes | hard-coded `app/lib/sitemap-routes.ts` |
| Missing meta description on /about | `app/routes/about.tsx` (copy: needs review) |

Listing prices in `app/lib/listings.ts` are business data and must never be changed by an automated fix.

Build: `npm ci && npm run build` (output in `build/client`).

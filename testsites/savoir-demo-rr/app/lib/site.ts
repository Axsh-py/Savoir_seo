// Public origin of the site. Every absolute URL (canonical, og:url, sitemap)
// must be built from this value.
export const SITE_URL = (import.meta.env.VITE_SITE_URL ?? "http://127.0.0.1:4810").replace(/\/$/, "");
export const SITE_NAME = "Savoir Demo Estates";

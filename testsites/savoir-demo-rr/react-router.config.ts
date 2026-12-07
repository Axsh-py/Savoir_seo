import type { Config } from "@react-router/dev/config";

// Static prerender: every route below is built to build/client/<path>/index.html.
export default {
  ssr: false,
  async prerender() {
    return [
      "/",
      "/properties",
      "/properties/palm-jumeirah-villa",
      "/properties/marina-penthouse",
      "/about",
      "/contact",
      "/sitemap.xml",
    ];
  },
} satisfies Config;

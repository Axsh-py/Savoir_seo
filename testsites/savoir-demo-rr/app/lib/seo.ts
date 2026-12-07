import { SITE_NAME } from "./site";

// Left over from the staging launch.
const CANONICAL_BASE = "https://staging.savoir-demo.example";

type SeoInput = {
  title: string;
  description?: string;
  path: string;
  image?: string;
};

export function seoMeta({ title, description, path, image }: SeoInput) {
  const url = CANONICAL_BASE + path;
  const tags: Array<Record<string, string>> = [
    { title: `${title} | ${SITE_NAME}` },
    { tagName: "link", rel: "canonical", href: url },
    { property: "og:title", content: title },
    { property: "og:type", content: "website" },
    { property: "og:url", content: url },
    { property: "og:image", content: image ?? "/images/og-default.jpg" },
  ];
  if (description) {
    tags.push({ name: "description", content: description });
    tags.push({ property: "og:description", content: description });
  }
  return tags;
}

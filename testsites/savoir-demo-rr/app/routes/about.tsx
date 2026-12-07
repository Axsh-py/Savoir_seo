import { seoMeta } from "../lib/seo";

export function meta() {
  return seoMeta({ title: "About Us", path: "/about" });
}

export default function About() {
  return (
    <>
      <h1>About Savoir Demo Estates</h1>
      <p>
        Savoir Demo Estates is a fictional brokerage created to test the Savoir SEO audit and fix workflow. Its pages
        are built with React Router and prerendered to static HTML, the same way many production property sites are
        delivered. Listing facts on these pages are sample data and do not describe real homes for sale.
      </p>
      <p>
        The site intentionally ships with a handful of technical SEO problems so the dashboard can show an audit, a
        fix on a dedicated branch, a successful build and a re-test against the built output. Nothing on this site
        is deployed to the public internet.
      </p>
    </>
  );
}

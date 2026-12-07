import { Link } from "react-router";
import { LISTINGS, formatAed } from "../lib/listings";
import { seoMeta } from "../lib/seo";

export function meta() {
  return seoMeta({
    title: "Luxury Homes in Dubai",
    description: "Villas and penthouses in Palm Jumeirah and Dubai Marina, presented by Savoir Demo Estates.",
    path: "/",
  });
}

export default function Home() {
  return (
    <>
      <h1>Luxury homes in Dubai</h1>
      <p>
        Savoir Demo Estates presents a small selection of villas and penthouses in Palm Jumeirah and Dubai Marina.
        Every listing below is viewed in person by our advisers before it is published, and each page lists the
        bedrooms, the built-up area and the asking price taken from the owner&apos;s mandate. Browse the current
        selection, read about how we work, or contact an adviser to arrange a private viewing.
      </p>
      <h2>Current selection</h2>
      <ul>
        {LISTINGS.map((l) => (
          <li key={l.slug}>
            <Link to={`/properties/${l.slug}`}>{l.name}</Link>, {l.bedrooms} bedrooms, {formatAed(l.priceAed)}
          </li>
        ))}
      </ul>
      <p>
        Our advisers cover Palm Jumeirah, Dubai Marina, Downtown Dubai and Emirates Hills. We work with buyers who
        are relocating, investing or upgrading, and we coordinate mortgage advisers, conveyancing and handover so a
        purchase can complete from abroad. Viewings run seven days a week by appointment.
      </p>
    </>
  );
}

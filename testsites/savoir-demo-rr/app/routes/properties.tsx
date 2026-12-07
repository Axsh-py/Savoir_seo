import { Link } from "react-router";
import { LISTINGS, formatAed } from "../lib/listings";
import { seoMeta } from "../lib/seo";

export function meta() {
  return seoMeta({
    title: "Properties for Sale",
    description: "Current villas and penthouses for sale with Savoir Demo Estates in Dubai.",
    path: "/properties",
  });
}

export default function Properties() {
  return (
    <>
      <h1>Properties for sale</h1>
      <p>
        These homes are available now. Each listing shows the number of bedrooms, the built-up area in square feet
        and the asking price in UAE dirhams as stated in the seller&apos;s mandate. Prices exclude the Dubai Land
        Department transfer fee and agency fees, which an adviser will set out before you make an offer.
      </p>
      {LISTINGS.map((l) => (
        <article key={l.slug}>
          <h2>
            <Link to={`/properties/${l.slug}`}>{l.name}</Link>
          </h2>
          <p>
            {l.community}, {l.bedrooms} bedrooms, {l.areaSqft.toLocaleString("en-US")} sq ft, {formatAed(l.priceAed)}
          </p>
          <p>{l.summary}</p>
        </article>
      ))}
    </>
  );
}

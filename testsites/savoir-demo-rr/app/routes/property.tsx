import { Link, useParams } from "react-router";
import { LISTINGS, formatAed } from "../lib/listings";
import { seoMeta } from "../lib/seo";

export function meta({ params }: { params: { slug?: string } }) {
  const listing = LISTINGS.find((l) => l.slug === params.slug);
  if (!listing) return [{ title: "Listing not found" }];
  return seoMeta({
    title: listing.name,
    description: `${listing.bedrooms}-bedroom home in ${listing.community}, ${listing.areaSqft.toLocaleString("en-US")} sq ft.`,
    path: `/properties/${listing.slug}`,
  });
}

export default function Property() {
  const { slug } = useParams();
  const listing = LISTINGS.find((l) => l.slug === slug);
  if (!listing) return <h1>Listing not found</h1>;
  return (
    <>
      <h1>{listing.name}</h1>
      <p>
        {listing.community} · {listing.bedrooms} bedrooms · {listing.areaSqft.toLocaleString("en-US")} sq ft
      </p>
      <p>
        <strong>Asking price: {formatAed(listing.priceAed)}</strong>
      </p>
      <p>{listing.summary}</p>
      <p>
        Viewings are by appointment with one of our advisers, who will share the floor plans, the service charge
        history and the title deed details before a visit. Offers are presented to the owner in writing.
      </p>
      <p>
        <Link to="/properties">Back to all properties</Link>
      </p>
    </>
  );
}

export type Listing = {
  slug: string;
  name: string;
  community: string;
  bedrooms: number;
  areaSqft: number;
  priceAed: number;
  summary: string;
};

// Listing facts come from the CRM export. Prices are business data and must
// only change through the listings workflow.
export const LISTINGS: Listing[] = [
  {
    slug: "palm-jumeirah-villa",
    name: "Signature Villa, Palm Jumeirah",
    community: "Palm Jumeirah",
    bedrooms: 6,
    areaSqft: 11250,
    priceAed: 48500000,
    summary:
      "A six-bedroom beachfront villa on the western fronds with a private beach, an infinity pool and direct views of the Dubai skyline. The residence was renovated in 2025 with a new kitchen, a cinema room and staff quarters, and it is offered with vacant possession.",
  },
  {
    slug: "marina-penthouse",
    name: "Full-Floor Penthouse, Dubai Marina",
    community: "Dubai Marina",
    bedrooms: 4,
    areaSqft: 7400,
    priceAed: 21900000,
    summary:
      "A full-floor penthouse with wraparound terraces above the marina, four en-suite bedrooms, a private lift lobby and two parking bays. The building offers a residents' spa, a 50-metre pool and concierge service around the clock.",
  },
];

export function formatAed(value: number) {
  return `AED ${value.toLocaleString("en-US")}`;
}

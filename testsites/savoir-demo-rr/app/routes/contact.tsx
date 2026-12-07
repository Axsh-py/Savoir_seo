import { seoMeta } from "../lib/seo";

export function meta() {
  return seoMeta({
    title: "Contact an Adviser",
    description: "Arrange a private viewing with a Savoir Demo Estates adviser in Dubai.",
    path: "/contact",
  });
}

export default function Contact() {
  return (
    <>
      <h1>Contact an adviser</h1>
      <p>
        Our advisers arrange private viewings seven days a week. Tell us which homes interest you, the dates you are
        in Dubai and how you prefer to be contacted, and an adviser will confirm a time within one working day.
        Because this is a test site, the form below is not connected to any inbox.
      </p>
      <form method="post" onSubmit={(e) => e.preventDefault()}>
        <label>
          Name <input name="name" autoComplete="name" />
        </label>{" "}
        <label>
          Email <input name="email" type="email" autoComplete="email" />
        </label>{" "}
        <button type="submit">Request a viewing</button>
      </form>
    </>
  );
}

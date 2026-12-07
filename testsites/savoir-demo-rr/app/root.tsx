import { Link, Links, Meta, Outlet, Scripts, ScrollRestoration } from "react-router";

export function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <Meta />
        <Links />
      </head>
      <body style={{ fontFamily: "Georgia, serif", margin: "0 auto", maxWidth: 860, padding: 24, color: "#141414", background: "#f7f3ea" }}>
        <header>
          <nav aria-label="Main">
            <Link to="/">Home</Link> · <Link to="/properties">Properties</Link> ·{" "}
            <Link to="/about">About</Link> · <Link to="/contact-us">Contact</Link>
          </nav>
        </header>
        <main>{children}</main>
        <footer>
          <p>Savoir Demo Estates is a fictional brokerage used to test Savoir SEO.</p>
        </footer>
        <ScrollRestoration />
        <Scripts />
      </body>
    </html>
  );
}

export default function App() {
  return <Outlet />;
}

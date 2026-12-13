# The GEO Audit Checklist

**A GEO audit is a check of what an AI answer engine receives, understands and can verify when it reads a web page.**

This checklist lists 76 checks you can run by hand, with a terminal and a text editor, in 8 categories. For each check, record one outcome and one piece of evidence:

- **ok** — the check passed;
- **warn** — something is present but weak or risky;
- **fail** — something required is missing or wrong;
- **not measurable** — the check could not be performed from the information available. Do not estimate.

## Start here: the five-fact test (2 minutes)

```bash
curl -s https://your-domain.example/ > home.html
```

Open `home.html` and look for: your name, one sentence that says what you do, your prices, where you operate, and a way to contact you. Each missing fact is missing for every reader that does not execute JavaScript.

## What this checklist is, and is not

- These are manual checks written for a person. They are not a copy of the rules of any audit engine.
- A GEO audit measures observable signals on a page. It does not predict a search ranking, a citation by an AI system, or revenue.
- The categories and their weights follow the PROOF X-Ray engine (engine 1.1.5, November 2026: up to 76 signals across 8 weighted categories).

| Category | Checks | Weight in the PROOF Score |
| :--- | :---: | :---: |
| GEO | 14 | 20 |
| Conversion | 8 | 20 |
| SEO | 14 | 15 |
| Trust | 9 | 10 |
| Local | 9 | 10 |
| Performance | 10 | 10 |
| Mobile | 5 | 10 |
| Technical Health | 7 | 5 |

## The checklist


### GEO

- [ ] `robots.txt` reviewed; the policy for AI agents is a decision, written down.
- [ ] Requests that identify as AI crawlers receive a `200`, and logs confirm it.
- [ ] `llms.txt` is live, factual, and identical to the pages.
- [ ] An `Organization` with a stable `@id` is in the raw HTML.
- [ ] Every `@id` reference resolves inside the graph.
- [ ] A `disambiguatingDescription` exists if the name collides.
- [ ] Every `sameAs` link loads and is current.
- [ ] Defined terms are published as `DefinedTerm`.
- [ ] Name, activity, prices, location and contact are in the raw HTML.
- [ ] The five core statements can be quoted alone.
- [ ] Headings name their sections.
- [ ] The top five customer questions are answered in 40 to 70 words each.
- [ ] Author and date are visible and match the structured data.
- [ ] `agent.json` lists only live endpoints, or does not exist.

### Conversion

- [ ] One sentence near the top names what is sold and for whom.
- [ ] Prices, or the way pricing works, are in the raw HTML.
- [ ] The main call to action is an `<a href>` or a form button.
- [ ] Link texts describe their destinations.
- [ ] One primary action dominates the page.
- [ ] `tel:` and `mailto:` links exist.
- [ ] Every form field has a label.
- [ ] The conditions of the offer are stated next to the call to action.

### SEO

- [ ] The title is specific and unique to the page.
- [ ] The meta description is present and readable.
- [ ] There is exactly one `<h1>`.
- [ ] Heading levels descend without skipping.
- [ ] The canonical URL is absolute, in HTTPS, and self-referencing.
- [ ] The `lang` attribute matches the content.
- [ ] `hreflang` annotations are reciprocal.
- [ ] No accidental `noindex`, in the tag or in the header.
- [ ] The sitemap returns `200` and is declared in `robots.txt`.
- [ ] Navigation uses `<a href>` links.
- [ ] Images have `alt` attributes.
- [ ] URLs are readable.
- [ ] Open Graph tags are present and the image loads.
- [ ] Every JSON-LD block is valid.

### Trust

- [ ] Plain HTTP redirects to HTTPS.
- [ ] No resource loads over plain HTTP.
- [ ] Legal name, registration number and address are stated.
- [ ] Legal notice and privacy policy are linked and load.
- [ ] A real person is named and verifiable.
- [ ] Every marked-up review is visible on the page and genuine.
- [ ] No hidden prose addressed to machines.
- [ ] Browser and crawler receive the same content.
- [ ] `security.txt` is published.

### Local

- [ ] Name, address and phone are text in the raw HTML.
- [ ] They are identical on the site, the business listing and the directories.
- [ ] A `LocalBusiness` with a `PostalAddress` is declared.
- [ ] Phone numbers use the international format in links and data.
- [ ] Opening hours match across the page, the data and the listing.
- [ ] The served area is named precisely.
- [ ] The place appears in the title or the main heading.
- [ ] Coordinates and a plain map link are present.
- [ ] The business listing is in `sameAs`.

### Performance

- [ ] The HTML size is known, and a budget is set.
- [ ] Time to first byte is consistent and reasonable.
- [ ] Compression is on.
- [ ] Static files carry a cache policy.
- [ ] No blocking script in the `<head>`.
- [ ] Stylesheets are few.
- [ ] Images declare `width` and `height`.
- [ ] Lazy loading is used below the fold only.
- [ ] Largest Contentful Paint: measured, or recorded as not measurable.
- [ ] Cumulative Layout Shift: measured, or recorded as not measurable.

### Mobile

- [ ] The viewport tag is present and standard.
- [ ] Zoom is allowed.
- [ ] No horizontal scroll at 360 pixels.
- [ ] Body text is readable without zooming.
- [ ] Links and buttons can be tapped with a thumb.

### Technical Health

- [ ] The page returns `200`.
- [ ] At most one redirect before the final address.
- [ ] A missing page returns `404`.
- [ ] UTF-8 is declared in the tag and in the header.
- [ ] The document starts with `<!doctype html>`.
- [ ] Every internal link on the page returns `200`.
- [ ] `robots.txt` returns `200`.

## Automate it

- Free audit: https://www.proofxray.com/en#audit-gratuit
- Verify a signed audit certificate: `npx proof-verify proofxray.com`

## Source and license

From *The GEO Audit: How to Check What ChatGPT, Claude and Perplexity Actually Read on Your Website*, by Arthur Mellin (2026). The book explains each check, with the command to run and a before/after example.

This checklist is published under the Creative Commons Attribution 4.0 International license (CC BY 4.0, https://creativecommons.org/licenses/by/4.0/). You may copy, adapt and republish it, including commercially, provided you credit "PROOF X-Ray" with a link to https://www.proofxray.com. The rest of this repository remains under its own license.

PROOF X-Ray is a website audit and verification software for SEO and GEO. It has no connection with radiology or medical imaging, nor with CERN's ROOT/PROOF analysis framework.

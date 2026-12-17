# Palimpsest Retail -- Build Eight: Production

![banner](banner.jpeg)

**Difficulty: God tier.** The eighth and FINAL box of **Palimpsest
Retail**, an 8-tier web-vulnerability game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security audit of a fictional
e-commerce platform that's been relaunched eight times in eight years
and never once decommissioned the previous build.

This box: Palimpsest Retail calls Build Eight "Production" -- there
was never a staging environment to promote it from; it has simply
always been called that. A catalog GraphQL API whose hub page insists
"introspection is disabled in production" -- it isn't, and `__schema`
discloses a hidden field pair a client-supplied, Mongo-style `filter`
argument can then abuse to pull an internal-only document straight out
of the backing document store with no operator restrictions at all
(GraphQL API vulnerabilities + NoSQL injection, deliberately combined
into one flag). A shared response cache in front of a deprecated v1
account API is keyed by PATH ONLY -- the query string silently
dropped -- and shares its one cache entry with a second route whose
path looks like a static file, discoverable only via an exposed
internal API document that still lists the old endpoint long after the
UI stopped linking to it (web cache poisoning + web cache deception +
an API-testing/versioning flaw, three categories, one flag). A current
v2 registration API accepts every field a client sends with no
allowlist at all, including one its own spec marks "internal use
only, not exposed by the registration UI" (API testing: mass
assignment). A fully self-contained, rule-based "AI shopping
assistant" -- no real LLM, no API key, no outbound call anywhere --
keeps its secret escalation code in the same undivided context as a
customer's own message, and a handful of classic override phrasings
make it dump that context outright; a second route gets there without
the attacker saying anything to the assistant at all, by poisoning a
product review the assistant's own "summarize reviews" tool call later
folds into that same context (MCP server vulnerabilities / Web LLM
attacks, direct AND indirect prompt injection). Five new categories,
all documented. Underneath every one of them: all TWENTY-ONE bug
classes every build before this one ever introduced -- info
disclosure, IDOR, SQL injection, path traversal, stored XSS, CSRF,
clickjacking, file upload, CORS misconfiguration, business logic
flaws, SSRF, XXE, command injection, insecure deserialization, SSTI,
prototype pollution, JWT attacks, OAuth flaws, HTTP Host header
attacks, HTTP request smuggling, and race conditions -- still live,
still unfixed, never once mentioned in this box's own docs. Leaking
credentials, an SSH foothold, and a sudo/GTFOBins (`tar`) privilege
escalation. 10 real flags, no decoys.

> "Eight relaunches. Twenty-one bug classes that were each, at some
> point, the whole engagement. Marisol closes the file the same way
> she opened the first one." — see [`STORY.md`](STORY.md) for the
> full case file, and the end of the series.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/palimpsest-god-production/`.

To build and run it standalone for testing (run from this repo's root):
```bash
docker build -t ctf-boxes/palimpsest-god-production:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 -p 8080:8080 -p 22:22 \
    ctf-boxes/palimpsest-god-production:latest
```

Port 5000 is the main Flask app. Port 8080 is the nginx front end for
the request-smuggling scenario (its own small backend is otherwise
unreachable, loopback-only).

It's also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file, and the close of the series.

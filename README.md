# API security testing lab: model the object graph first, because payloads are the easy part

API security testing labs fail in a predictable way: they teach the payload and skip the authorization model. A tester who can recite BOLA and mass assignment but has never mapped an object graph cannot find either in production, because both vulnerabilities live in the gap between "the API returned this object" and "who was supposed to be able to ask." My thesis: API testing is authorization-model testing with a payload appendix, and this lab exists to build the model-first instinct that separates operators from tool runners. Everything below assumes the OWASP API Top 10 as taxonomy -- API1 (BOLA) through API9 (improper inventory) -- but assumes nothing about the payloads.

## BOLA is not a vulnerability class -- it is a missing question

Broken Object Level Authorization occurs wherever an endpoint resolves an object from an attacker-supplied identifier without checking the requester's relationship to it. The mechanics are trivial -- increment `/api/v2/orders/8841` to `/api/v2/orders/8842` -- which is precisely why a lab that stops there teaches nothing. The real skill is identifier archaeology: learning from response shapes, sequential UUIDs, GraphQL node IDs, and error messages what the object namespace looks like and which endpoints accept which identifier forms. REST endpoints, webhook URLs, download links, and export jobs frequently accept the same identifiers under different authorization paths, and the export path is statistically the one that forgot the tenant filter. The lab drills a capture-first workflow against a deliberately leaky target:

```
GET /api/v2/orders/8841          # 200, attacker's own order
GET /api/v2/orders/8842          # 200, someone else's order, full PII
GET /api/v2/orders/8842?fields=id  # 200 -- object existence oracle
GET /api/v2/orders/not-mine      # 404 vs 403 differential maps the guard
```

The deeper issue: BOLA moves the line where trust ends, and defenders consistently draw it in the wrong place. The frontend filter is not a boundary; the tenant check at the resolver is. Teams that fixed BOLA by hiding IDs in the UI have converted a broken access check into a security-through-obscurity bet, and UUID entropy is the bet's only payout -- one leaked identifier (support ticket, email link, Referer header, analytics URL) collapses it.

## The two-account oracle

The model that organizes everything authorization-shaped in this lab is what I call the two-account oracle: every authorization question, whatever its class, reduces to the same sensor -- two principals with different entitlements, the same request, and a structural diff of the responses. The oracle works because authorization is by definition relational, and a single account can never observe the relation, only the result. Its power is in what it detects that no payload can: a 403 whose body still names the object is an existence leak; a 200 with an empty array is a resolver that skipped the tenant filter but kept the query; a 200 with full PII under user B's session is the finding itself; a redirect to a login page is an authentication gap one layer below. Setup is discipline: provision account A (one tenant), account B (another), and where possible account C with read-only cross-tenant scope -- the B/C diff separates "tenant filter missing" from "tenant filter present but objects leak through search." The mechanics -- same request matrix, two sessions, structural diff -- script fine; the entitlement model that tells you which diffs matter is human work, and that is the part worth learning.

## Mass assignment is an architecture confession

Mass assignment happens when a framework binds the request body directly to a domain object -- Rails `update` with strong parameters misconfigured, Django `ModelForm` with fields unset, Spring `@RequestBody` into a JPA entity, Express spreading `req.body` into a model update. The testing method is differential: observe the fields the API returns (responses leak the object's true shape), then submit each unexposed-but-plausible field on create and update verbs -- `role`, `verified`, `quota`, `owner_id`, `status`, `tenant_id` -- and watch for acceptance:

```
PATCH /api/v2/users/4417 HTTP/1.1
Content-Type: application/json
```

```
{"city": "Tehran", "is_admin": true, "plan": "enterprise", "quota": 999999}
```

A 204 with the new role reflected in a subsequent `GET /me` is the finding; a 200 that silently ignores the fields is a near-miss worth noting, because the same binding on a password-reset or account-linking endpoint escalates from privilege tweak to full account takeover. The lab teaches field-guessing as a systematic exercise -- include lists, GraphQL input types, OpenAPI specs, and old API versions are all field dictionaries -- because the field that works is usually one the current UI never sends. What it confesses: mass assignment tells you the organization never drew an explicit contract between the wire format and the domain model, and where one endpoint binds loosely, its siblings do too.

## The operator decision path on a new API

Given a fresh API and a bounded engagement, the fork order matters more than depth. Fork one: read the spec or explore blind? The tempting option is blind exploration, because "real attackers have no spec." Wrong turn as a first move: the spec -- OpenAPI, GraphQL introspection, even the frontend's network panel -- is a map that takes minutes to acquire and hours to rebuild by guessing, and using it is not cheating, it is triage. The blind pass belongs later, hunting the endpoints the spec omits, which is where API9 lives. Fork two: which endpoint class gets the two-account oracle first? The tempting option is the admin API, because privileged endpoints feel high-value. Wrong turn in most estates: the admin surface is usually the best-guarded (it was designed to be a boundary), while the shared surfaces -- search, export, webhook registration, file download -- carry tenant logic built by different teams under different reviews. My yield order: export and report-generation endpoints first, search and listing second, object CRUD third, admin last. Fork three: an endpoint returns 404 for a foreign object -- safe, or existence oracle? The tempting option is to log it as protected and move on. Wrong turn: time the response. A 404 that takes 340 ms against 20 ms for a valid object is a database query that found the row and then decided to lie -- an enumeration primitive against any guessable ID space.

## Authentication at the API edge is a family of quiet failures

API authentication fails in ways web auth does not: machine-to-machine endpoints accepting API keys with no rotation and no scoping; JWTs validated for signature but not audience or issuer; endpoints checking token presence but not claims; internal endpoints checking nothing, on the assumption the network perimeter handles it. The lab pattern is to test every endpoint three ways -- no credentials, valid low-privilege credentials, and valid credentials belonging to a different tenant -- and to diff the responses structurally, not just by status code. This is why the lab is manual-first; the two-account differential is the sensor, and no payload list reproduces it.

## GraphQL and REST share the disease and differ in surface

GraphQL concentrates API failure modes into a single endpoint: introspection hands you the schema, batching and aliases let you issue thousands of object requests in one POST, defeating rate limiters that count requests rather than resolvers, and field-level authorization is a per-resolver responsibility that one unguarded resolver breaks for everyone who can spell the query. The lab runs both deliberately so testers feel the difference in attack economics: in REST the attacker must discover the vulnerable endpoint; in GraphQL the attacker discovers the vulnerable field, and the schema tells them every field that exists.

| Lab module | Attack primitive | What it actually teaches | Production yield |
|---|---|---|---|
| BOLA enumeration | identifier swap, two-account diff | where the tenant check must live | highest -- API1 everywhere |
| Mass assignment | extra-property PATCH/POST | wire-to-domain contract gaps | high, escalates to ATO |
| Token handling | tamper matrix on JWT/keys | claim-by-claim validation audit | high on API2 |
| GraphQL surface | aliased batch, schema recon | per-field authorization thinking | high on graph estates |
| Rate/consumption | alias flooding, export loops | cost model per resolver/endpoint | medium, DoS-adjacent |
| Shadow APIs | version diff, spec archaeology | inventory is a security control | high on mature estates |

## Quantitative reality: identifier spaces and rate-limit economics

The lab's exercises all have arithmetic underneath, and the numbers decide which attacks are real. Identifier entropy: a sequential integer ID on 10 million orders is trivially enumerable -- 10^7 requests at 50 per second is about 55 hours of raw enumeration, which sounds slow until the API accepts ranges, pagination, or GraphQL aliases that pack 100 lookups into one request, collapsing it to 33 minutes of traffic. A UUIDv4 identifier carries 122 random bits; at one million guesses per second, covering half that space (2^121) takes longer than the universe has existed, which is why UUIDs defeat brute force entirely -- and why every real-world UUID-based BOLA I have found came from a leaked identifier (an email link, a webhook URL, a Referer header), not from guessing. Rate-limit arithmetic is the other half: an API limit of 100 requests per minute per token is a real boundary for a single session -- but two accounts, or five, or the API-key-per-environment pattern most SaaS products hand out freely, multiply the budget, and a batching GraphQL endpoint converts N limits into one. The export-endpoint math is the sleeper: a 50,000-record CSV export at 2 MB is one request, and an unrestricted export loop is exfiltration at whatever the endpoint's own throughput is -- no scanner rate limit applies to a request the API itself amplifies. Token entropy: I have assessed APIs whose password-reset tokens were 6 digits -- a 10^6 space at 100 attempts per minute without lockout is under 3 days, minutes with parallelism -- inside the same product whose 128-bit API keys were fine.

## The lab's real product is a habit, plus the defender's view

Nothing in this material is exotic: BOLA, mass assignment, broken authentication, and excessive data exposure account for the overwhelming majority of real API compromises, and all are found by the same loop -- model the object graph, establish two identities, diff every request across them, treat every returned field as a candidate input.

For the defender reading this, the same loop defines the telemetry: log every object-level access with requester identity, object ID, and tenant, then alert on cross-tenant patterns -- a principal whose object-access histogram suddenly spans tenants it has never touched is BOLA in progress. Diff accepted versus declared fields in schema validation middleware, and treat 404/403/200-empty differentials as tunable noise, because the attackers diff them too.

Mass assignment has a cheap structural detection: schema validation with `additionalProperties: false` at the gateway rejects the entire class before it reaches a binder.

## Cost accounting: what API testing spends, and where it is loudest

API testing has a noise profile friendlier than web fuzzing. The two-account oracle is nearly free: a request matrix of a few hundred GETs across two sessions is indistinguishable from a power user, and it is where the highest-severity class (BOLA) lives -- the best noise-to-yield trade in the discipline. Mass-assignment probing is quiet in volume but distinctive in shape: a burst of unexpected-field PATCHes reads as a deliberate probe, worth scheduling outside peak if the client's fraud systems consume the same signals. The loud tiers are enumeration and consumption testing: ID-space sweeps against sequential IDs at rate, alias-batched GraphQL bursts, and export loops are all patterns built to move volume, and each is a SIEM-grade event if the client watches API metrics. The discipline that keeps it professional: run boundary tests last, from the whitelisted test account, with the client's platform team watching, and reconcile every state change at the end of each session -- an unreconciled side effect is the difference between a lab exercise and an incident.

## Failure modes and how they announce themselves

Failure one: the mass-assignment probe returns 204 but nothing changed -- no new role in `GET /me`. Right recovery: check whether the 204 came from an idempotent update handler that deserialized and discarded, or whether the change landed on a different object (a `tenant_id` in the body may have rebound the request to another tenant's record -- which is itself a finding, occasionally the bigger one). Failure two: the two-account diff shows identical responses everywhere, and the tester concludes authorization is uniform. The usual cause is entitlement contamination: account B was created through the same signup flow as A and inherited the same default role. Right recovery: verify the entitlements differ by reading each account's own permission surface (`GET /me`, feature flags) before trusting any negative diff. Failure three: the alias batch returns errors for every alias, and the GraphQL module reads as "batching blocked." Look at the error class -- if it is per-alias authorization failures, batching works and the field-level checks are the finding; if it is a query-depth rejection, the cost limiter exists and the module moves to cost-boundary probing. Failure four, the one that ends relationships: an export test against production writes a 2 GB export job to the client's object storage and bills their egress. Right recovery: declare the export test's expected cost in the engagement plan, run it once, document the bytes, and delete the artifacts -- side effects are the test, and unmanaged side effects are how authorized work becomes an incident.

## Where the finding actually paid

One admission, stated plainly: on the last three mature-API engagements, the finding that paid was never the one the client's prior scanner reported -- it was a legacy version path (`/api/v1/`, kept alive for one enterprise customer's integration) that skipped the tenant middleware the v2 routes all shared. API9 is not inventory hygiene theater; on real estates the old version is where the authorization model predates the lesson.

An API is only as secure as its least-guarded resolver, and you will never find that resolver with payloads -- you find it by asking the object graph who is allowed to speak.

## The dialectic: the strongest defense, stated honestly

Give the API defense its best case. A well-built API platform can enforce: object-level authorization centralized in a policy layer (OPA or an authorization middleware keyed on route + object type, not scattered in handlers), schema-validated request bodies with strict additionalProperties:false so mass assignment cannot land, non-sequential identifiers (UUIDv4 or opaque handles) with per-object ACL checks, per-token rate limits tied to identity rather than IP, and CI tests that replay every route with a second tenant's object ID and fail the build on a 200. Stated that way, BOLA is structurally impossible: no request reaches a handler without the policy layer answering "does this subject own this object?"

The bypass evolution against that stack is real, and each rung exists because I have hit it. Centralized policy dies to the route that was never registered in it -- a new endpoint ships, the middleware allowlist defaults to allow, and the one unregistered route carries the whole class. Strict schema validation dies to the parameter that is validated but never authorized: the schema in the body is clean, but the object ID in the query string or the JSON path was never policy-relevant. UUID identifiers die to the leak, not the guess: identifiers appear in response bodies of other endpoints, in webhook URLs, in export filenames, and enumeration was never the requirement -- possession of one valid ID is. CI replay tests die to test drift: the route matrix is generated from the OpenAPI spec, and the routes that only exist in the deployed build (the internal one, the beta flag) are absent from the spec.

## End-to-end trace: one BOLA request, from guess to takeover

Follow one artifact: a GET request that reads another tenant's object.

1. Context. The tester holds two accounts, A and B, in the same API. Account B creates an invoice; the response body includes id: 8f14e45f-invoice-... Transition: authorization boundary becomes a concrete object handle.
2. Clone. The tester replays the exact request account B sent -- same route, same headers -- with account A's token, changing only the object ID.
3. Edge. Any gateway sees a fully authenticated, correctly scoped, rate-compliant request. Transition: the probe becomes invisible at every layer that checks identity.
4. Handler. The route's code loads the object by ID from the repository; no ownership predicate exists in the query. Transition: data access becomes an authorization decision that was never made.
5. Response. 200 with the serialized object. Transition: the missing predicate becomes disclosed data.
6. Escalation. The same pattern is replayed against write routes -- PATCH on the object ID, then a password-reset route keyed on the same object graph.

## Actor tiers: the same endpoint, three opponents

Script kiddie: swaps IDs by hand in Burp Repeater, sequential where the API still uses integers, and triggers rate limits or WAF blocks with high request volume. Defenders see spike patterns on a single route from one token -- the tier most API anomaly rules are tuned for.

Organized intrusion set: harvests identifiers from every place APIs leak them -- export links, webhook registrations, referral URLs -- and probes at one request per route per hour across a pool of free-tier tokens.

Advanced actor: skips probing entirely. They use the API the way a legitimate integration would, guided by documentation for the partner program they joined, and exploit only the authorization model's blind spots that a partner is structurally allowed to have.

## Detection engineering artifact: Splunk for cross-tenant object reads

The rule that pays on real API logs -- flag tokens reading object IDs they never created:

```spl
index=api_access sourcetype=api:routes
| rex field=uri "/invoices/(?<invoice_id>[A-Za-z0-9\-]+)"
| lookup invoice_owners invoice_id OUTPUT owner_token
| where isnotnull(owner_token) AND owner_token != auth_token
| stats count by auth_token, invoice_id
```

False-positive budget: the invoice_owners lookup only works if object ownership is materialized somewhere queryable -- most shops have it in the database and nowhere else, which is the real prerequisite of this rule.

## What I would hunt next

The adjacent surface: read-your-writes authorization gaps in event-driven flows -- the object is updated via a queue, and the consumer applies the write without the ownership context the HTTP path enforced -- I would hunt every async consumer that trusts producer-validated input. Batch endpoints: the per-object authorization done in the single-item route is often absent in the /batch variant, and I would replay every batch route with mixed-ownership payloads. The object graph is the attack surface; hunt every path that reaches it without passing the front door.

## Proof of concept

`v5-poc/api-security-testing-lab-poc.py` runs the two-account oracle end to end against a vulnerable target it starts in-process: account A replays account B's object route with only the ID changed, and probes the PATCH binder with fields the UI never sends.

```
def probe_bola(token_a, observed_path):
    code_a, obj = request("GET", observed_path, token_a)
    foreign = next_id(observed_path)          # sequential namespace
    code_f, fobj = request("GET", foreign, token_a)
    if code_f == 200 and fobj.get("owner") != obj.get("owner"):
        print("[bola] GET %s -> 200 owner=%s  BOLA CONFIRMED"
              % (foreign, fobj.get("owner")))
```

Expected output on the lab fixture: a setup line proving the two entitlements differ, then the BOLA CONFIRMED line, then the mass-assignment acceptance line listing the bound fields.

## The lab

`v5-lab/api-security-testing-lab-lab.yml` runs the same vulnerable Flask API as a compose service on 127.0.0.1:5000 -- or skip docker: the POC embeds the target in-process and runs standalone in seconds.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

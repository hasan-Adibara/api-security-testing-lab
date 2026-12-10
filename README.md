# API security testing lab: model the object graph first, because payloads are the easy part

API security testing labs fail in a predictable way: they teach the payload and skip the authorization model. A tester who can recite BOLA and mass assignment but has never mapped an object graph from a REST response cannot find either in production, because both vulnerabilities live in the gap between "the API returned this object" and "who was supposed to be able to ask." My thesis: API testing is authorization-model testing with a payload appendix, and this lab exists to build the model-first instinct that separates operators from tool runners. Everything below assumes the OWASP API Top 10 as taxonomy -- API1 (BOLA), API2 (broken authentication), API3 (property-level authorization, the modern name for mass assignment), API4 (unrestricted resource consumption), API9 (improper inventory) -- but assumes nothing about the payloads, because payloads are the cheap half of the work.

## BOLA is not a vulnerability class -- it is a missing question

Broken Object Level Authorization occurs wherever an endpoint resolves an object from an attacker-supplied identifier without checking the requester's relationship to it. The mechanics are trivial -- increment `/api/v2/orders/8841` to `/api/v2/orders/8842` -- which is precisely why the lab's emphasis is wrong if it stops there. The real skill is identifier archaeology: learning from response shapes, sequential UUIDs, GraphQL node IDs, and error messages what the object namespace looks like and which endpoints accept which identifier forms. REST endpoints, webhook URLs, download links, and export jobs frequently accept the same identifiers under different authorization paths, and the export path is statistically the one that forgot the tenant filter. The lab drills a capture-first workflow against a deliberately leaky target:

```
GET /api/v2/orders/8841          # 200, attacker's own order
GET /api/v2/orders/8842          # 200, someone else's order, full PII
GET /api/v2/orders/8842?fields=id  # 200 -- object existence oracle
GET /api/v2/orders/not-mine      # 404 vs 403 differential maps the guard
```

The deeper issue: BOLA moves the line where trust ends, and defenders consistently draw it in the wrong place. The frontend filter is not a boundary; the tenant check at the resolver is. Teams that fixed BOLA by hiding IDs in the UI have converted a broken access check into a security-through-obscurity bet, and UUID entropy is the bet's only payout -- one leaked identifier (support ticket, email link, Referer header, analytics URL) collapses it. Where does that leave the lab? Drilling enumeration discipline, because in production the finding is rarely handed to you as an integer.

## Mass assignment is an architecture confession

Mass assignment happens when a framework binds the request body directly to a domain object -- Rails `update` with strong parameters misconfigured, Django `ModelForm` with fields unset, Spring `@RequestBody` into a JPA entity, Express spreading `req.body` into a model update. The request `{"city": "Tehran", "is_admin": true}` succeeds not because a check failed but because no check was ever conceived; the field was simply on the object. The testing method is differential: observe the fields the API returns (responses leak the object's true shape), then submit each unexposed-but-plausible field on create and update verbs -- `role`, `verified`, `quota`, `owner_id`, `status`, `tenant_id` -- and watch for acceptance:

```
PATCH /api/v2/users/4417 HTTP/1.1
Content-Type: application/json
```

```
{"city": "Tehran", "is_admin": true, "plan": "enterprise", "quota": 999999}
```

A 204 with the new role reflected in a subsequent `GET /me` is the finding; a 200 that silently ignores the fields is a near-miss worth noting, because the same binding on a password-reset or account-linking endpoint escalates from privilege tweak to full account takeover. The lab teaches field-guessing as a systematic exercise -- include lists, GraphQL input types, OpenAPI specs, and old API versions are all field dictionaries -- because the field that works is usually one the current UI never sends. What it confesses: mass assignment tells you the organization never drew an explicit contract between the wire format and the domain model, and where one endpoint binds loosely, its siblings do too.

## Authentication at the API edge is a family of quiet failures

API authentication fails in ways web auth does not: machine-to-machine endpoints accepting API keys with no rotation and no scoping; JWTs validated for signature but not audience or issuer; endpoints checking token presence but not claims; internal endpoints checking nothing, on the assumption the network perimeter handles it. The lab pattern is to test every endpoint three ways -- no credentials, valid low-privilege credentials, and valid credentials belonging to a different tenant -- and to diff the responses structurally, not just by status code. A 403 that leaks the object's existence is an enumeration primitive; a 200 with an empty array is often a resolver that skipped the tenant filter; a 200 with a tenant-prefixed error message leaks the namespace. The reason this matters: the status code is the least informative part of the response, and scanners built on 401/403 detection are structurally blind to the most common real-world pattern -- authenticated access to data you should not own. This is why the lab is manual-first; the two-account differential is the sensor, and no payload list reproduces it.

## GraphQL and REST share the disease and differ in surface

GraphQL concentrates API failure modes into a single endpoint: introspection hands you the schema, batching and aliases let you issue thousands of object requests in one POST, defeating rate limiters that count requests rather than resolvers, and field-level authorization is a per-resolver responsibility that one unguarded resolver breaks for everyone who can spell the query. REST spreads the same weaknesses across a large URL surface where each endpoint must independently implement the check. The lab runs both deliberately so testers feel the difference in attack economics: in REST the attacker must discover the vulnerable endpoint; in GraphQL the attacker discovers the vulnerable field, and the schema tells them every field that exists.

| Lab module | Attack primitive | What it actually teaches | Production yield |
|---|---|---|---|
| BOLA enumeration | identifier swap, two-account diff | where the tenant check must live | highest -- API1 everywhere |
| Mass assignment | extra-property PATCH/POST | wire-to-domain contract gaps | high, escalates to ATO |
| Token handling | tamper matrix on JWT/keys | claim-by-claim validation audit | high on API2 |
| GraphQL surface | aliased batch, schema recon | per-field authorization thinking | high on graph estates |
| Rate/consumption | alias flooding, export loops | cost model per resolver/endpoint | medium, DoS-adjacent |
| Shadow APIs | version diff, spec archaeology | inventory is a security control | high on mature estates |

## The lab's real product is a habit, plus the defender's view

Nothing in this material is exotic, and that is the point: BOLA, mass assignment, broken authentication, and excessive data exposure account for the overwhelming majority of real API compromises, and all are found by the same loop -- model the object graph, establish two identities with different entitlements, diff every request across them, treat every returned field as a candidate input.

For the defender reading this, the same loop defines the telemetry: log every object-level access with requester identity, object ID, and tenant, then alert on cross-tenant patterns -- a principal whose object-access histogram suddenly spans tenants it has never touched is BOLA in progress. Alert on property-acceptance anomalies by diffing accepted versus declared fields in schema validation middleware, and treat 404/403/200-empty differentials as tunable noise, because the attackers diff them too.

Mass assignment has a cheap structural detection: schema validation with `additionalProperties: false` at the gateway rejects the entire class before it reaches a binder, and its rejection log is your enumeration-attempt feed.

## Where the finding actually paid

One admission, stated plainly: on the last three mature-API engagements, the finding that paid was never the one the client's prior scanner reported -- it was a legacy version path (`/api/v1/`, kept alive for one enterprise customer's integration) that skipped the tenant middleware the v2 routes all shared. API9 is not inventory hygiene theater; on real estates the old version is where the authorization model predates the lesson.

An API is only as secure as its least-guarded resolver, and you will never find that resolver with payloads -- you find it by asking the object graph who is allowed to speak.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

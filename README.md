# API Security Testing Lab

A buildable lab plus methodology for the OWASP API Top 10 â€” designed so every vulnerability class has a concrete, reproducible exercise.

## Lab design
Dockerized REST + GraphQL application with intentional implementations of each API Top 10 class â€” plus the telemetry to observe exploitation. Every scenario has a safe, clearly-marked boundary.

## Scenario coverage
1. **BOLA/BOPLA**: object ID access across tenants â€” including the IDs hidden in GraphQL nodes and nested fields
2. **Broken authentication**: token handling flaws, refresh-token logic gaps, JWT class issues
3. **Mass assignment**: extra-field injection across the common framework patterns (which fields each framework auto-binds)
4. **Resource consumption**: pagination abuse, batch queries, GraphQL depth/cost â€” the practical DoS class
5. **SSRF via API**: the URL-fetching endpoint pattern and its cloud-metadata variants

## GraphQL specifics
- Introspection policy testing (disabled introspection is not a security control â€” test the schema discovery alternatives)
- Node-ID enumeration (base64'd object IDs are a classic)
- Mutation-level authz â€” queries often tested, mutations forgotten

## Methodology notes
API testing differs from web testing in one crucial way: the API contract is the ground truth. Diff the contract (spec vs implementation) â€” the gaps are where the bugs live.


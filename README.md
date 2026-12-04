# API Security Testing Lab

A buildable lab plus methodology for the OWASP API Top 10, designed so every
vulnerability class has a concrete, reproducible exercise. Labs exist because
API testing is a pattern-recognition skill, and patterns are learned by
exploiting them, safely, on purpose-built targets.

## Lab design

A dockerized REST and GraphQL application with intentional implementations of
each API Top 10 class, plus the telemetry to observe exploitation, because the
observation is half the learning: seeing what your exploit looked like in the
logs is what makes you a better report writer and a better detection partner.
Every scenario has a safe, clearly-marked boundary, and the boundaries are
enforced in the lab configuration rather than in a README paragraph, because a
lab you can wander out of teaches the wrong reflexes.

## Scenario coverage

BOLA and BOPLA scenarios cover object-ID access across tenants, including the
IDs hidden in GraphQL node types and nested fields, because the ID-hiding is
the actual skill: attackers do not need you to publish IDs, they need your
object references to be predictable. Broken authentication covers token
handling flaws, refresh-token logic gaps, and the JWT classes that the JWT
playbook in this profile details, with the lab focusing on where the token is
accepted rather than how it is forged. Mass assignment covers extra-field
injection across common framework patterns, and the lab documents which fields
each framework auto-binds, because the exploit is knowing the binder better
than the developer did. Resource consumption covers pagination abuse, batch
queries, and GraphQL depth and cost, the practical DoS class that no scanner
finds. SSRF via API covers the URL-fetching endpoint pattern and its
cloud-metadata variants, with the lab emulating metadata endpoints so the
exercise is honest without a cloud bill.

## GraphQL specifics

Introspection policy testing comes with the honest framing: disabled
introspection is not a security control, and the lab teaches the discovery
alternatives (field suggestions in error messages, GET-based introspection,
spec files left in JS bundles) so that a hardening ticket saying
"introspection disabled" gets tested rather than trusted. Node-ID enumeration
covers the Relay-style base64 identifiers, decode, increment, re-encode, which
remains one of the most reliable API findings in the field. Mutation-level
authorization is the recurring gap: queries get tested, mutations get trusted,
and the lab's mutation scenarios are designed to prove that trust unfounded.

## Methodology notes

API testing differs from web testing in one crucial way: the API contract is
the ground truth. The methodology therefore starts with the contract: pull the
spec, diff the spec against the implementation, and test the gaps, because the
gaps are where the bugs live. Undocumented endpoints, fields implemented but
not documented, and documentation promising behavior the implementation never
shipped are all finding classes in themselves, and they fall out of the
contract diff before any exploitation begins.

## Scope and authorization

The lab runs on your own hardware and contains no external dependencies. The
methodology it teaches applies only to APIs you are authorized to test, and
the lab's telemetry is the reminder to carry into engagements: your testing is
visible to someone, and testing that respects that fact is testing that gets
invited back.

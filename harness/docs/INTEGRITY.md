# Security harness: integrity checks (4.0.0-beta.5)

The integrity checks are a second group of checks that run after the gate. They ask one question:
did this pull request make the harness, or the repo's protection, weaker? They run from the base
branch's code, never from the pull request's, and they report a second required check,
**Integrity verdict**.

Each part has its own section below. Each section is written by the pull request that built it.

## A. Wiring, the Integrity lock and the agent rule

(Written by PR A.)

## B. Hidden characters, injection phrases and the outside-content stop

(Written by PR B.)

## C. The sentinel

(Written by PR C.)

## D. Settings and base tests

(Written by PR D.)

## E. Code owners and the agent identity

(Written by PR E.)

## F. The outbound limit for agent jobs

(Written by PR F.)

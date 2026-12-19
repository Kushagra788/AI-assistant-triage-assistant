# Checkout service (tier 1, owner payments-squad)

## Elevated 5xx after deploy
Compare error onset with recent deploys. If onset is within 30 minutes of a deploy and error rate is more than 5x baseline, rollback is the preferred mitigation. Rollback requires on-call approval. See INC-2041.

## Tax client timeouts
Symptoms: cart total fails to load, 500/504 on /cart/total. Check tax-calculation client latency and timeout budget.

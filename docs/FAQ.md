# FAQ

## Why a wire tap with no stack traces, instead of Bullet, Prosopite or Squawk?

**Rowtrap needs no instrumentation, so by itself it can't show you the line of code that sent a query.** It only sees the connection. If you have one Rails app, Bullet or Prosopite will point you closer to the cause, and Squawk checks migration files without needing a database.

What you get for that trade-off:

- **One tool for every stack.** The same binary covers Go, Node, Python, any ORM and raw SQL, with nothing to install in the app.
- **Loops spread over a connection pool.** `Promise.all` over a Node pool, or goroutines on `pgxpool`, put each query on a different connection. Rowtrap matches them up again.
- **Three checks in one run:** N+1s, unbounded `SELECT`s and migration locks, judged by what your tests really sent.

**If your SQL already has comments that name the call site, Rowtrap prints it.** It reads SQLCommenter, Marginalia and plain `/* app/views.py:42 */` comments, and shows the controller, route or `file:line` next to each N+1 and unbounded `SELECT`. How exact that is depends on the comment: some libraries send a controller and route, but no line. You don't have to switch anything on in Rowtrap, and adding or removing comments never changes what is found, or your baseline.

Without comments, use the report and the diff. It names the tables, the join column and both queries. With a [baseline](../README.md#already-have-problems), only new findings fail, so the cause is usually in the pull request you are looking at.

## What if my tests only create one or two rows?

It depends on the check:

| Check | What your tests need |
|---|---|
| N+1 | at least 3 different parent rows. List, API and integration tests often have them; unit tests often don't |
| Unbounded `SELECT` | a query that really returns 1,000 rows. Lower `max-unbounded-rows` if your test data is small |
| Migration locks | no rows at all, but the check is opt-in, and the table has to exist before the run |

With one or two rows Rowtrap reports nothing. That isn't proof that the code is fine.

## Does the waste summary show what an N+1 costs in production?

**No. It shows what the N+1 cost in the run that Rowtrap watched.** In `ci-gate`, that is your test suite. "50.6% of the DB time" means that these queries made up half of the time your tests spent waiting for PostgreSQL. Use it to decide which N+1 to fix first, not to predict p99 latency or an RDS bill: production has other data, other traffic and a longer network path.

- **Measured, not estimated.** Rowtrap times each query on the wire, from sending it to PostgreSQL until the answer is complete, and adds up the times over all connections. It sends no extra queries.
- **It decides nothing.** Times change from run to run, so they never affect the verdict and are never written to a baseline.
- **`rowtrap audit` shows the same for the traffic it sees,** so there the shares describe that traffic, for as long as it was watching.

## Will it spam our CI with false positives?

**It can be wrong, so here is what we measured** on unmodified projects with the default settings:

| Suite | Result |
|---|---|
| healthchecks, 1,806 tests, 56,181 queries | 0 N+1 chains in each of 3 runs |
| FastAPI template, 58 tests, about 580 queries | 0 N+1 chains |
| Umami API suite, 279 tests, about 4,980 queries | 0 chains in 11 of 12 runs, 1 false positive in the other |

**The Umami false positive** is an app that re-reads the same rows on every request, for example to check who is signed in. If the pool happens to reuse the connection that listed those rows, it looks like a loop. We also replayed one recorded Umami run 8 times, with its queries packed onto only 2 or 4 connections. v1.2.0 reported exactly the same chains as the last build before pool matching, in 8 of 8 replays, so pool matching added none. But 7 of those 8 contained at least one chain, so a very small pool makes this more likely.

Three limits matter most here. The [full list](../README.md#limits) is in the README.

- **Re-reads across connections are ignored.** If a query lists `users.id` and other connections then look up `users.id`, Rowtrap doesn't report it. A real pooled loop of that form is missed too.
- **Rowtrap remembers the last 256 parent results.** Under very heavy parallel load, it can miss or undercount an N+1.
- **Parallel tests should not share a database.** Several tests at once can look like one loop.

Loops in your test setup are reported too, because they are real queries. On an older codebase, expect some findings on day one. [Commit a baseline](../README.md#already-have-problems), and only new ones fail the build.

## Why pay $499 if the code is Apache-2.0 and there is no licence server?

**You don't have to.** Everything in this repository is under the [Apache License 2.0](../LICENSE), including the licence check. The licence lets you use it commercially, and lets you maintain a fork without the check.

| | Price |
|---|---|
| Local runs, coding agents and public repositories | free, with the full gate and full reports |
| CI on private repositories, with the official action and binaries | $499 per organisation per year |

The key saves you from maintaining that fork: you use the prebuilt, checksum-verified releases as they are, and get email support (best effort, no SLA). The price is flat, for unlimited private repositories and people.

- **Nothing phones home.** The key is checked offline, inside the binary. Rowtrap makes no outbound requests and has no telemetry.
- **For procurement:** it is a one-time annual payment by Stripe, with no auto-renewal, and Stripe emails a PDF invoice. The key usually follows within a few hours, 24 at most.
- **Try it first:** there is a free 14-day evaluation key, and a full refund within 14 days if Rowtrap doesn't work on your stack. Details are under [Pricing](../README.md#pricing).

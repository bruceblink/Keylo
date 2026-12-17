# K1.1 Redis rate-limit and lockout baseline

Baseline under test: `2a5e91d58f5004679a7a4c310aca7e45f9d2e59c`.

## Run in an isolated Linux development environment

```bash
bash scripts/check_k1_redis_rate_baseline.sh
```

Requires local Docker, Python 3, Bash, Rust and the locked Keylo dependencies. The script uses pinned Redis 8.6.2 Alpine and PostgreSQL 17 Alpine images, the local Unix Docker socket, host networking with loopback-only listeners, independently allocated free local ports and fresh synthetic passwords. PostgreSQL is dedicated to LOCK-05; all other baseline tests retain their existing isolated Redis scope. The runner removes both of its temporary containers on exit. It does not read the deployment Redis URL, DATABASE_URL or TEST_DATABASE_URL. The opt-in tests are ignored by ordinary cargo test. The full CI pipeline explicitly invokes this runner after compiling the normal Rust tests, reusing the same coverage-instrumented build profile. A missing prerequisite or failed assertion fails the explicit runner and CI. For a local release build, pass `--release`.

## Assertions and boundaries

- The unchanged RATE-07 fixture supplies the principal, window, limit and expected allowed/denied totals and counter value.
- Two independently initialized production-mode AppState objects share a unique synthetic key prefix and the same actual Redis server. A barrier releases five tasks across both objects. The test checks two allowed responses, three denied responses, a final stored count of five and a positive TTL no greater than the configured window.
- A malformed counter on a separate synthetic key causes a real Redis INCR error. Both objects must deny the request and retain the malformed value. The test does not assert that the accompanying EXPIRE had no side effect.
- The current API uses wall time. The test avoids the bucket boundary and checks that the bucket did not change. This is not the injected timestamp in the frozen fixture.
- The current API returns only a Boolean; it cannot distinguish exhaustion from unavailability. Independent AppState objects are not independent Keylo processes. This baseline does not execute the full RATE-07 contract, verify HTTP status mapping, assert absence of unavailable outcomes, or certify deployed ACLs.
- Keep the frozen fixture and evidence-matrix classifications unchanged. The K0/K1.1 gates remain open; this does not authorize K1.2 or production changes.

## Per-vector execution evidence

The explicit runner writes one integration log and eight exact OAuth filter logs in its disposable directory. The script scripts/check_k1_redis_rate_evidence.py consumes those logs before cleanup.

- The integration log must contain exactly one successful test for every RATE-01 through RATE-09 and LOCK-01 through LOCK-08, followed by one 17 passed; 0 failed; 0 ignored result.
- The eight OAuth logs must contain exactly one named test for OAUTH-01 through OAUTH-08, each followed by one 1 passed; 0 failed; 0 ignored result.
- The checker requires the complete set of 25 vector IDs. It rejects missing, duplicate, unknown, filtered or failed test evidence. It reports execution evidence for the current legacy baseline and does not change the frozen evidence matrix or stage gates.
- The checker has offline regression tests in scripts/test_check_k1_redis_rate_evidence.py. The normal CI preflight runs those tests before the full disposable Redis and PostgreSQL runner.

## RATE-03 paired quota extension

Extension baseline: `6805faca4e074253a8629d3d7de242cb300c1c82`.

- The unchanged RATE-03 fixture seeds account and source counters at 2 and 0, respectively. The test calls the actual paired rate API with account limit 2 and source limit 5, checks a denied response and reads back account count 3 and source count 1.
- Both counters must have a positive TTL no greater than the configured window. Each test uses an independent synthetic prefix. The explicit runner executes the ignored baseline tests serially on the same disposable authenticated Redis container.
- The fixture timestamp is used only to locate the seed values; the actual runtime bucket is checked against wall time. Boolean denial is not evidence of a typed outcome or HTTP 429. This is partial baseline evidence only, not full RATE-03 contract acceptance. No production runtime changes or gate changes.

## RATE-02 independent quota extension

Extension baseline: `326333dd345962072d6e8c718434a033bd535c30`.

- The unchanged RATE-02 fixture seeds source-A at count 2 and leaves source-B absent. Call the real single-quota API for source-B first, require allow and read count 1 while source-A stays at 2. Then call source-A, require denial and read count 3 while source-B stays at 1.
- Check valid TTL on both actual Redis counters and verify that adjacent bucket keys remain absent under the unique synthetic prefix. The runner executes the real Redis baseline tests serially against one disposable authenticated server.
- The test maps the fixture's synthetic bucket to one actual wall-clock bucket, not a fixed-time adapter. Boolean denial does not prove the typed Exhausted outcome or HTTP 429. This is partial baseline evidence, not full RATE-02 backend contract acceptance. No production runtime or gate changes.

## RATE-01 fixed-window rollover extension

Extension baseline: `73ab4c412f14f4cd7ca1f67c9e9a499f065a93f2`.

- Use the unchanged RATE-01 fixture's 60-second window and limit 2. With a unique synthetic principal, execute three calls in one actual wall-clock bucket and assert allowed, allowed, denied with stored counts 1, 2, 3. Check that the adjacent key is absent before rollover.
- Wait for the next real wall-clock bucket and assert the fourth call is allowed, new counter is 1, old counter remains 3, and both TTLs are positive and bounded by 60 seconds. Alignment and crossing wait is at most roughly one configured window plus bounded command deadlines; the complete observation has an 85-second deadline.
- The runner executes the real Redis baseline tests serially in one disposable authenticated container. Grouping the initial calls near an actual boundary is not the fixture's injected timestamp schedule, and Boolean denial does not verify typed Exhausted or HTTP 429. This is partial RATE-01 baseline evidence only. No runtime, production or gate changes.

## RATE-04 sequential service quota extension

Extension baseline: `d25aa7bddf37d20d5709068a147b2b1143e0aa90`.

- The unchanged RATE-04 fixture seeds global/scoped quota counters at 5/0 with limits 5/2. Map fixture source-A to a reserved documentation IP and account-A to a synthetic service identifier. Derive the real service handler's hashed quota keys and call the actual public service-token route in process with the request peer extension, production-mode state and an authenticated disposable Redis.
- Verify HTTP 429 and the too_many_requests JSON error, no access token, the global count rises to 6 and the scoped count stays 0, with valid TTLs. The request is rejected before credential verification; no database, deployed HTTP listener or real user credential is needed.
- This covers the service route's sequential early-return behavior in one actual wall-clock bucket. It is not the fixture's injected timestamp schedule, does not cover all password/OIDC entry points, and does not establish target typed storage outcomes. Keep frozen fixtures, evidence classifications and phase gates unchanged.

## RATE-09 introspection compatibility extension

Extension baseline: `fb628bcc232ea438e2a44764631c4c4e12c8c11b`.

- Use the unchanged RATE-09 fixture to seed the introspection source quota at 59 with a 60-second window and limit 60. Mint and independently decode a valid synthetic subject JWT using the isolated state's keys. Map source-A to a reserved documentation peer IP; call the actual service-integration route and handler in process. Verify HTTP 200/active at count 60, then HTTP 200/inactive at count 61 and a positive bounded TTL.
- Seed a malformed counter on a separate reserved peer IP and submit the same valid subject token. Require HTTP 200 with only the inactive field, retain the malformed value, and verify the original source counter is unchanged. The failed command does not certify all dependency or network failure modes.
- This is handler-level legacy compatibility evidence without startup service authorization middleware, a deployed listener or database; the separate database-backed middleware tests remain unchanged. Map the fixture bucket to wall time, not an injected clock. The underlying Boolean API still conflates exhaustion and unavailability; target typed outcomes and target HTTP review remain open. No fixture reclassification, runtime, production or stage gate changes.

## RATE-06 paired command failure extension

Extension baseline: `c6514850c3ed26d735da26352f1223e361215251`.

- Derive the account/source keys, window, limits and zero initial counts from the unchanged RATE-06 fixture. Use two separate synthetic prefixes and a single actual wall-clock bucket. Exercise the legacy paired-quota API against authenticated disposable Redis with a non-integer first or second counter.
- When the first counter fails, require denial and unchanged second count. When the second fails, require denial and retained first increment (1), with the malformed second value intact. Repair only that second counter and submit a new explicit request; require allowance and stored counts 2/1. Check bounded positive TTLs and that the bucket did not change.
- This observes legacy sequential partial consumption, not target PostgreSQL confirmed rollback or lost commit acknowledgment. The legacy Boolean API cannot certify typed Unavailable, HTTP 503, credential issuance or target atomicity; EXPIRE on a malformed key may still have a side effect. Preserve frozen vectors, evidence classifications, and all stage gates. No runtime or production changes.

## RATE-05 pre-write connection stall extension

Extension baseline: `9925c9d2eef91d67279b8724371641e776628d2f`.

- Use the unchanged RATE-05 fixture's empty initial counts, source, window and limit. Map source-A to a reserved documentation peer IP and exercise the actual public service-token route in process with production-mode isolated state. A loopback-only fault listener accepts the first Redis TCP connection but never answers or forwards it; require a bounded timeout rejection with legacy HTTP 429/too_many_requests and no access or refresh token. Independently observe both synthetic quota keys absent in the authenticated disposable real Redis before and after the failure.
- After confirming no write, drop the first connection and enable a one-connection relay to the same isolated Redis. A new explicit quota request through the same AppState and global principal must be allowed with counter 1, valid TTL and unchanged wall-clock bucket; scoped counter stays absent. This proves quota recovery, not a successful credential exchange. The listener and relay are test-local tasks and are aborted on drop.
- The initial CI run observed a 1.002-second rejection but failed a test-only two-second minimum. The locked redis 1.2.0 client defaults to a one-second connection timeout inside Keylo’s three-second cap. The corrected observation uses the accepted unanswered socket, a 750 ms lower bound to exclude immediate rejection, and the unchanged bounded response deadline; it does not require the outer cap to expire. Runtime deadlines are unchanged.
- This is one controlled connection setup stall before any backend forwarding, not pool exhaustion, a command timeout after writing, or an unknown commit. No deployed service, real credentials, database, or injected production clock. The legacy Boolean API cannot certify typed Unavailable or target HTTP 503. Preserve frozen vectors, evidence classifications and all stage gates.

## RATE-08 configuration and overflow extension

Extension baseline: `9d9d18c2ea511a8a98b113fecb143c202b7dc02e`.

- Derive zero-window, zero-limit and exact signed 64-bit maximum overflow input from the unchanged RATE-08 fixture. Check the actual common configuration validation through database, in-memory and setup startup entry points: zero window, scoped limit and global limit receive their specific diagnostics; positive quota settings do not receive those diagnostics. Other environment-dependent diagnostics are outside this observation.
- On authenticated disposable Redis, deliberately bypass startup validation only in the isolated direct storage API call: zero window is clamped and returns allow; zero limit denies but writes count 1 with bounded TTL. The one-second zero-window TTL is not raced for an independent post-response count read; the acknowledged Boolean return is the observed legacy result.
- Seed the exact maximum i64 count without TTL; require overflow denial, retained numeric value and repaired positive TTL (the separate EXPIRE command may still succeed). Repair only the synthetic overflow key, then require allowance/count 1 and unchanged zero-limit counter within one actual wall-clock bucket.
- Prior isolated detached preflight at corrected PR #60 head `b3f85414d05b5341637dded718dad3294eba1422` executed all nine baseline tests successfully in 23.82 seconds. These are differences from the target no-write contract, not approval of invalid deployed configuration or proof of typed Unavailable/HTTP 503. Preserve frozen vectors, evidence classifications and stage gates. No runtime or production changes.

## LOCK-01 shared threshold and real expiry extension

Extension baseline: `624a140b7d60d71b9ccfdd02520c66ef2b809fee`.

- The existing opt-in test target and runner now also exercise the actual Redis-backed lockout API. Keep the historical file and script names so CI invocation and reproduction commands are unchanged.
- Derive threshold 2, lockout TTL 30 seconds, initial count, relative ten-second failure gap and expected lock/unlock outcomes from the unchanged LOCK-01 fixture. Independently initialize two AppState objects with a unique synthetic prefix on the same authenticated disposable Redis. Instance A records the first failure; observe count 1, positive bounded TTL and no lock. Instance B sees the unlocked state and records the second failure after the fixture's relative gap. Observe counter retirement, the wall-clock deadline within the operation's timestamp bounds, positive lock TTL and both instances locked.
- Wait for the actual lock key to expire with bounded polling; do not shorten the TTL, rewrite the deadline or substitute an injected runtime clock. Confirm both instances unlocked, then record a fresh failure and observe count 1, new positive TTL and no lock. The observation uses real wall time; it does not assert the exact synthetic-clock equality boundary or HTTP 429. This is sequential storage API evidence, not a cross-process concurrency or successful credential issuance test.
- Detached preflight at accepted PR #61 head `572749ae2cbc324b2e6900afc25bddf88c3ea377`: 10 passed, 0 failed in 87.37 seconds. LOCK-01 observed first count 1 / TTL 30, lock TTL 30, natural physical expiry, recovery count 1 / TTL 30. No deployed backend, production credentials, runtime implementation or phase-gate changes. Preserve frozen vectors and classifications; full contract acceptance remains a later stage.

## LOCK-02 sliding failure expiry extension

Extension baseline: `3a6da482f25bd1942743406da01043856662030a`.

- Derive initial count 1, threshold 3, renewed count 2, fresh count 1, TTL 30 seconds and the initial one-second synthetic remaining lifetime from unchanged LOCK-02. Use two independently initialized AppState objects, one synthetic principal and the authenticated disposable Redis. Seed a five-second actual TTL to leave scheduling margin; do not pretend the synthetic one-second boundary has been replayed.
- Instance A records a second failure below threshold. Verify count 2, no lock, a strictly later absolute expiry and remaining TTL greater than the seed TTL. Bound the renewed deadline by actual Redis server TIME immediately before and after the operation plus 30 seconds, not the application's wall clock.
- Poll until Redis naturally expires the renewed counter, and verify server TIME has reached its observed deadline. Instance B records a fresh failure; require count 1, no lock, positive TTL and a new absolute expiry bounded by the same server-time calculation. Do not shorten the counter TTL after the renewal.
- Targeted detached preflight at the accepted PR #62 head `760d7472f60ce7ca9ae741d255a698cd8a96f191`: 1 passed, 0 failed (10 filtered out), 30.26 seconds; seed TTL 5000 ms, renewed count 2/TTL 30000 ms, physical expiry, fresh count 1/TTL 30000 ms, no lock. Formal candidate additionally checks absolute deadlines against Redis TIME. No exact synthetic time or cross-process transaction acceptance, no HTTP or credential issuance assertion; frozen vectors, evidence classifications and phase gates remain unchanged.

## LOCK-03 active lock preservation extension

Extension baseline: `2a9effb5c2e30e92e3779aec0ca8d69a1c64c9e6`.

- Derive initial zero failure count, threshold 2, configured TTL 30 seconds, initial active lock remaining lifetime 20 seconds and relative one-second gap from unchanged LOCK-03. Initialize two independent AppState objects with those settings on the same authenticated disposable Redis and a unique synthetic prefix. Translate the fixture's marker to real wall time and seed the lock with its remaining lifetime.
- Observe logical lock marker, exact Redis absolute expiry (PEXPIRETIME), positive PTTL and absent failure counter. Instance A records a failure while locked: legacy storage API acknowledges with unit, not the target typed Locked outcome. Verify logical marker and absolute expiry are unchanged, PTTL has not increased, the failure counter is still absent and instance B still sees the lock.
- After the fixture's one-second relative gap, instance B invokes the legacy clear primitive and must return `LoginLockoutError::Locked`. Both instances still observe an active lock, exact original marker and absolute expiry remain unchanged, PTTL has not increased and failure counter remains absent. No lock is deleted, recreated or extended by the test after initial seed.
- This is a sequential active-lock storage baseline, not the fixed synthetic timestamp, HTTP 429, credential issuance, verified credential version/subject transaction or cross-process concurrency acceptance. Existing Compose evidence for HTTP and OIDC in-flight clear remains separate. Preserve the frozen fixture, evidence classifications, stage gates and production runtime unchanged.

## LOCK-04 unlocked failure clear extension

Extension baseline: `e8983f5dfd0b3a3bb65191537731c039f57c398d`.

- Derive the initial count 1, remaining lifetime 20 seconds and expected Cleared/zero-count result from unchanged LOCK-04. The fixture does not specify threshold or TTL; choose explicit valid test settings (threshold 2, TTL 30 seconds) and translate the initial remaining lifetime to actual Redis. Two independent AppState instances share the synthetic prefix and a separate control principal.
- Seed one unexpired failure for the target and control principals, without lock markers. Instance A invokes the legacy clear primitive and must acknowledge success; verify target failure key absent, PTTL -2 (key absent), no lock and instance B sees unlocked. Repeat clear on instance B and require no keys recreated.
- As additional legacy regression controls, record one fresh failure after clear; require count 1, positive bounded TTL, no lock and exact original control count/absolute expiry unchanged. This establishes scoped counter removal and restart, not a successful authentication or credential issuance event.
- The target fixture includes an active subject and equal verified/current credential versions. The legacy clear API does not take these values; the test checks fixture fields but cannot revalidate them inside a successful authentication transaction, nor execute the target PostgreSQL transaction or exact synthetic clock. Existing Compose evidence remains separate. Preserve frozen vectors, evidence classifications, stage gates and production runtime.

## LOCK-06 incomplete threshold recovery extension

Extension baseline: `ff58157c266c0559a115c866ed10701f0820899e`.

- LOCK-05 remains a target difference; the separate legacy domain recheck characterization below is not the target transactional interleaving or a LOCK-05 pass.
- Derive count 2 at threshold 2, configured TTL 30 seconds, remaining lifetime 20 seconds and absent lock marker from frozen LOCK-06. Two independent AppState objects share an isolated authenticated Redis and synthetic principal. Seed the exhausted counter with the remaining lifetime. The legacy marker-only check returns unlocked; this is not authorization to complete authentication.
- Require the actual legacy clear primitive to return typed Locked, publish a lock marker whose deadline lies within the operation's wall-clock bounds plus 30 seconds, assign positive bounded PTTL and retire the failure counter. Independent instance observes locked and a repeated clear returns Locked without rewriting original marker or absolute expiry.
- Add a separate legacy stale-marker negative control (not a frozen LOCK-06 input): seed count at threshold plus a logically expired marker with live TTL. Both instances' clear calls must return typed Unavailable; retain both values and exact original absolute expiries. Neither confirmed lock recovery nor uncertain rejected clear is treated as authorization. No expiry is shortened or rewritten after seeding.
- Sequential storage evidence only; target allowed outcomes and version/subject fields are read but credential issuance, HTTP, actual migration/rollback, exact synthetic clock and target PostgreSQL transaction are not executed. Existing HTTP/Compose evidence remains separate. Keep frozen vectors, evidence classifications, stage gates and production runtime unchanged.

## LOCK-07 late clear after confirmed threshold extension

Extension baseline: `f61bcc731ca24e24c94a97b9bff54e0cbd393dbf`.

- Use frozen LOCK-07's initial count 1 and ordered schedule. Derive threshold 2 from the threshold-crossing failure, remaining lifetime 20 seconds from 130 minus 110, configured lock lifetime 30 seconds from 140 minus 110, and relative completion gap one second from 111 minus 110. The fixture does not explicitly supply threshold/configuration or a principal name; use those derived settings and one synthetic principal on authenticated disposable Redis.
- Initialize two independent AppState instances. Seed the below-threshold counter with real remaining TTL and no marker. Use two one-shot channels to enforce B's unlocked storage precheck, A's actual threshold failure, independent observation of the published lock and retired counter, then B's late clear after the relative one-second gap. The channels, not the sleep, enforce the happens-before relationship.
- Require B's clear to return typed Locked, the original lock marker and exact Redis absolute expiry to remain unchanged, remaining TTL not to increase, no failure counter to reappear, and both instances to observe the active lock. Bound the whole interleaving; no TTL is shortened, rewritten or injected into the runtime.
- This is an ordered two-AppState storage baseline in one process, not actual password verification, successful authentication, credential issuance, HTTP, cross-process execution or the target PostgreSQL transaction. Existing OIDC/Compose interleaving evidence remains separate. Preserve frozen vectors, classifications, stage gates and production runtime.

## LOCK-08 command timeout and acknowledgment loss extension

Extension baseline: `eb610a8722146b72cbf322ac72c3ebfff93f641e`.

- Frozen LOCK-08 requires Unavailable for check timeout and unsuccessful confirmation of successful authentication. Read the initial count 1, remaining lifetime 20 seconds and relative one-second gap from the unchanged fixture. It does not specify a threshold or TTL; choose threshold 2 and TTL 30 seconds to exercise ordinary below-threshold clear.
- Use an authenticated disposable real Redis and a loopback-only narrow RESP2 relay. Forward original setup and command bytes; observe the actual GET null reply, withhold it while keeping both sockets open, and require the actual lockout check to return typed Unavailable within its existing budget. Independent Redis observation must preserve the initial counter, exact absolute expiry and absent lock.
- Issue a separate explicit clear after the first rejection. Forward the actual lock GET, failure count GET and DEL, confirm the real server's integer reply 1, but withhold it from the client until the clear returns Unavailable. Verify independently that the counter was deleted, PTTL is -2 and the lock remains absent; no compensation or automatic retry is instructed. Restore transparent forwarding for an explicit check through the same AppState and require confirmed unlocked without recreating keys.
- This demonstrates a real legacy command-reply timeout and ambiguous DEL acknowledgment despite an actual Redis side effect. It is not a lost PostgreSQL transaction COMMIT acknowledgment, exact synthetic-clock schedule, credential issuance, HTTP 503 or target atomicity proof. Existing HTTP/Compose evidence remains separate; retain frozen vectors, evidence classifications, stage gates, and production runtime unchanged.

## OAUTH-01 duplicate insert and single consumption extension

Extension baseline: `dd08742c01c57559d9482407d50f464e0a5e7ac4`.

- Use frozen OAUTH-01's empty initial records, four ordered steps, original 600-second lifetime and duplicate deadline 500 seconds after the original start. Map the abstract login-A label to a canonical random UUID and the synthetic clock to an actual wall-clock anchor. The one-second sleeps preserve relative step gaps, not an injected runtime clock.
- Use the actual crate-internal OAuth storage methods in a test-only module: two independently initialized AppState objects share one unique synthetic prefix on authenticated disposable Redis. Verify SET NX EXAT success, raw serialized bytes and exact absolute expiry. Require a separately valid same-ID record with a different deadline to be rejected by the second instance without changing either original value or absolute expiry; the explicit validity control rules out rejection solely due to an invalid input.
- Consume through the second instance and compare the full original record. Require physical key absence with PTTL -2, then replay through the first instance and require confirmed missing, no recreated key and no process-local state fallback.
- Extend (do not replace) the existing opt-in runner to execute the ignored crate-internal test on the same disposable container; require exactly one successful targeted result. Ordinary tests still ignore it, and existing rate/lockout invocation remains unchanged. No runtime API visibility or behavior change.
- This establishes sequential two-AppState legacy storage evidence, not an HTTP redirect/callback, credential issuance, cross-process contention or the target PostgreSQL transaction. Keep all frozen vectors, evidence classifications, stage gates and production runtime unchanged.

## OAUTH-02 exact expiry and lifetime boundary extension

Extension baseline: `c447145e8c6d5f85efaeda0a8774eb04f8509f29`.

- Frozen OAUTH-02 supplies expiry 700, consume timestamp 700, and attempted expiry 1301 at time 700. Assert the existing pure record validation accepts one second before expiry, rejects at exact expiry, accepts 600 seconds remaining and rejects 601 seconds remaining using these unchanged synthetic timestamps.
- On authenticated disposable Redis, seed a logically expired record with a deliberately longer physical TTL. Verify the original bytes and positive PTTL before invoking actual consume, require missing and physical key removal through GETDEL, then reject replay. The direct fixture write models stale data; it is not a normal store success.
- Additional live TTL control: store a separate valid three-second record using the actual method, verify exact Redis PEXPIRETIME, wait for Redis expiry with bounded polling (no manual delete or expiry rewrite), confirm Redis TIME reached its deadline and actual consume returns missing.
- For the live 601-second over-limit call, sample early in a wall-clock second, require rejection within that same sampled second and independently verify the key remains absent. A 600-second deadline at the same anchor is a positive validity/storage control; actual insertion may occur slightly later. Verify its original bytes, exact physical expiry, successful consume, all fixture keys absent, and no process-local fallback in either AppState.
- Extend the existing opt-in runner with one explicit ignored lib test and exact one-result guard, preserving all prior invocations. Exact synthetic time is exercised only by pure validation, not by the Redis adapter. No HTTP 400/no-redirect, credential issuance, cross-process or target PostgreSQL acceptance is claimed. Retain frozen vectors, evidence classifications, stage gates and production runtime unchanged.


## OAUTH-03 consume before proof rejection and replay extension

Extension baseline: `60c369f5397e26394954bc492034cfbb0c9b0d36`.

- Frozen OAUTH-03 maps expiry 700 and callback timestamps 110/111 to a live 590-second remaining lifetime and one-second relative gap. Two valid-format synthetic proofs differ while provider, provider revision, purpose and state remain identical. No injected runtime clock.
- Use two independently initialized AppState objects with a unique prefix on authenticated disposable Redis; store and inspect original bytes, absolute expiry and positive PTTL, confirm actual GETDEL returns the original and independently observe key absence before checking the mismatching proof with the real context predicate. A matching-proof positive control excludes other context mismatch reasons.
- Attempt replay via the other AppState after the one-second gap. Require confirmed missing, no recreated key, a separate positive store/consume/context control, both keys absent and no process-memory fallback. This test does not itself invoke HTTP or issue credentials.
- Extend the existing runner by one exact ignored lib test and one-result guard, without replacing any prior tests. Separately extend the existing isolated Compose HTTP mismatched-browser case to replay the first state using its original proof, require HTTP 400 and exact public error response (no credential fields), confirm key absence after both attempts, and preserve the independent authorization positive control. Compose evidence is only accepted when that job executes successfully.
- Preserve frozen vectors, evidence classifications, runtime behavior and K0/K1.1/K1.2 gates. This does not establish successful upstream exchange, cross-process contention, persistent credential absence or target PostgreSQL transaction acceptance.


## OAUTH-04 provider revision and purpose replay extension

Extension baseline: `765c327b098a3e4d33b8892f5657262faac0b258`.

- Frozen OAUTH-04 has two initial records (login-A, link-A), expiry 700, both callbacks at 110 and both replays at 111. Map to two distinct canonical UUIDs with a shared live 590-second remaining deadline and a one-second relative replay gap; sequential real calls, not an injected clock.
- Store actual Login and Link records through two independent AppState objects on authenticated isolated Redis. Verify original bytes, absolute expiry and positive PTTL. First consume returns original login and physical absence before comparing a provider differing only by revision. The link record must remain byte-for-byte unchanged with its original deadline. Then consume the valid Link record and observe physical absence before submitting Login as the wrong purpose while keeping provider and proof correct.
- Require original-context positive predicate controls for both consumed records, both confirmed missing on replay through the other instance, both keys remain absent and no local fallback. This storage test does not execute HTTP or issue credentials.
- Preserve the full prior runner and append one exact ignored lib test and one-result guard. Extend isolated Compose's provider revision probe with exact HTTP 400 error, physical removal and replay checks. Add a separate purpose-mismatch HTTP probe: use an issued disposable login state and its actual browser proof, replace only its serialized purpose with structurally valid synthetic Link data at the original absolute expiry, confirm the live record, then call the public login callback twice. Require exact HTTP 400 public error and key absence on both attempts. This is a controlled persisted-record fixture, not authenticated Link issuance or actual account linking. HTTP evidence requires successful CI Compose execution.
- No runtime, frozen vector, evidence classification, K0/K1.1/K1.2 gate or production changes. No persistent credential absence, cross-process concurrency, exact synthetic runtime clock or target PostgreSQL acceptance claimed.


## OAUTH-05 structural duplicate state before consumption

Extension baseline: `97c9ca8bce135547172edc73a5f4a1a6230324f2`.

- Frozen OAUTH-05 maps login-A expiry 700, duplicate state callback at 110 and consume at 111 to one canonical UUID with 590 seconds remaining and a one-second relative gap. Preserve the real callback parser and use the actual public OAuth router over isolated loopback HTTP, with the same canonical state twice and otherwise valid code and browser proof. No database or upstream exchange is needed for the structural-error branch.
- On authenticated disposable Redis, store the original transaction through AppState. Verify exact bytes, absolute expiry and positive PTTL. Require HTTP 400 exact public parameter error, protective headers, no redirect and no transaction cookie retirement. Check dedicated server GETDEL command statistics before/after (calls, rejected calls and failed calls unchanged), original bytes and exact physical expiry unchanged. INFO is strictly test-only; do not expand production ACL or reset server statistics.
- After one second consume via a separately initialized AppState; require full original record, precisely one additional successful GETDEL (positive counter control), physical key absence and PTTL -2. The command counts plus pre-consumption parser path substantiate no Redis consume; no direct instrumentation of every AppState invocation, target backend store-call audit or production claim.
- Preserve all prior tests and append one exact ignored route-module test and one-result guard. Extend the isolated Compose structural callback probe to include duplicate state, compare original raw record and positive nonincreasing TTL, exact public error, no cookie/redirect, corrected cancellation and key absence. The Compose fixture uses only existing allowed Redis commands and does not need INFO.
- No frozen fixture, evidence classification, runtime, stage gate or production change. The local test is real HTTP for the malformed request and direct storage consumption for the second step, not a successful upstream OAuth exchange.


## OAUTH-06 two-instance consumption competition

Extension baseline: `6ae6ac6ff41d66560d63862fff7b43be64678b2f`.

- Frozen OAUTH-06 specifies one login-A record, expiry 700, two instances and two concurrent consume requests at 110, exactly one Consumed and one InvalidOrMissing. Map the record to one canonical UUID and a real 590-second remaining lifetime; no injected clock.
- Independently initialize two AppState objects (not clones), sharing only the authenticated disposable loopback Redis namespace. Store through the real adapter; verify original serialized bytes, absolute expiry and positive PTTL. Use a two-participant async barrier and join both consume futures within a bounded observation. Each adapter call uses a separate Redis connection. Require precisely one full original record and one confirmed missing result, no storage errors, physical key absence (GET nil/PTTL -2) and no local fallback in either AppState. No winner ordering or scheduler fairness is assumed.
- Preserve all prior tests and append one exact ignored lib test and one-result guard. Existing isolated Compose four-callback contention remains independently enforced; this new case exercises the exact two-request storage vector, not an additional HTTP or separate OS-process test.
- No runtime, frozen fixture, evidence classification, K0/K1.1/K1.2 gates or production changes. This is Redis adapter evidence within one test process, not target PostgreSQL dual-process or credential issuance acceptance.


## OAUTH-07 committed insertion and consumption acknowledgment loss

Extension baseline: `6284b7ef1e4f44f1c7827b6c45d0ed9b47e67684`.

- Frozen OAUTH-07 maps live login-A and attempted login-B to distinct canonical UUIDs and a real 590-second remaining deadline. Both synthetic operations at 110 are performed sequentially against that same deadline; no injected clock.
- Use the existing narrow authenticated loopback RESP2 relay, extracted as shared test-only support for LOCK-08 and OAUTH-07. Validate all original application command arguments and exact backend replies; forward unmodified bytes, withhold the actual SET +OK and GETDEL bulk record, and hold each socket until the application has returned. No synthetic success response, server mutation by the relay, production ACL expansion or global counter reset.
- Direct store insertion must return Unavailable, while the independent observer confirms B committed with exact original bytes and absolute expiry, A unchanged. Use the actual public callback for committed GETDEL with withheld reply: HTTP 503 exact error/no credentials, no redirect, protective headers and no cookie retirement. Independently confirm A absent, B unchanged; release the relay and explicitly retry A through the healthy public route, requiring exact HTTP 400, cookie retirement, no reinsertion or local fallback. B remains live until disposable Redis cleanup; no compensating write or claim of rollback.
- Preserve the prior runner and append one exact ignored lib test and one-result guard. The insertion path is direct storage, not actual HTTP issuance (requires a provider database); existing Compose outage HTTP issuance/consumption remains separate evidence. Only the committed-but-unacknowledged Redis branch is tested here, not every possible ambiguous commit outcome or target PostgreSQL transaction fault.
- No runtime, frozen fixture, evidence classification, K0/K1.1/K1.2 gates or production changes.


## OAUTH-08 legacy marker and unknown record version rejection

Extension baseline: `23648ed7c8a59e3db83efbd65a54324f2d542ad5`.

- Frozen OAUTH-08 defines legacy login-A and login-B at version 99, expiry 700, both consume at synthetic time 110 and both InvalidOrMissing/HTTP 400/no credential issuance. Map to distinct canonical UUIDs and a real 590-second remaining lifetime for B. A has no fixture expiry; give its physical test key the same positive deadline. No injected clock.
- Seed only owned test keys on authenticated disposable loopback Redis via SET NX EXAT: released pre-R15 marker string 1 and a structurally decodable, otherwise valid version-1 record with only its version changed to 99. Independently observe exact raw bytes, positive PTTL and absolute expiry. Use the actual public OAuth callback with syntactically valid state and browser proof; require exact HTTP 400, no credential fields/redirect, protective headers, cookie retirement and physical key absence after each callback. Replay through the other independently initialized AppState router and require the same outcome. Preserve B bytes/deadline until its own callback.
- After both failures, use a fresh current-version record as positive storage control (actual store, exact observation, cross-instance consumption, confirmed missing on replay). Verify all owned keys absent and no process-local fallback. Local negative HTTP tests do not need a provider DB and cannot establish persistent credential absence or successful upstream exchange.
- Retain all previous tests and append one exact ignored lib invocation and one-result guard. Preserve the existing Compose incompatible-record cases (including version 2), verify exact transformed bytes before callback, add explicit version 99 and repeat the legacy marker/version 99 callbacks using their original browser proof. Compose acceptance depends on successful remote CI; the existing fresh authorization reaches only the controlled exchange boundary.
- No runtime, frozen fixture, evidence classification, K0/K1.1/K1.2 gates or production changes. Completing the current Redis OAuth vector suite does not establish target PostgreSQL acceptance or unlock the replacement implementation.

## LOCK-05 legacy domain recheck characterization

Extension baseline: `859fdca059dc1e56271b37c513e4aabb7bb6303e`.

- Frozen LOCK-05 requires StaleCredentialOrSubject, no credential issuance and retained failure count 1 after a credential revision or subject deactivation. The legacy users schema does not carry the fixture's monotonic credential version. Exercise actual password change and account deactivation as two distinct domain mutations, not synthetic numeric version writes. Because the first legacy clear deletes the counter, map the two steps to independently created users rather than falsely replaying the identical target principal. Initial counter lifetimes are 20 and 19 seconds, derived from the two fixture steps; choose threshold 2 and configured TTL 30 seconds.
- Use a fresh authenticated loopback PostgreSQL 17 container, actual migrations, an isolated Redis prefix and the real public OIDC route in process. A test-only BEFORE INSERT trigger scoped to one synthetic user waits on a PostgreSQL advisory lock. Observe the actual INSERT blocked by the test backend after password and active-context checks; meanwhile invoke the real change_user_password or set_user_active transaction, including its existing session revocation statements. Verify committed user state, no persisted sessions, exact original Redis counter and absolute expiry, and positive TTL before releasing the gate. This avoids the table SHARE lock that would block domain revocation itself.
- The expected observation is deliberately a legacy difference: a late HTTP 200 with an opaque browser-session cookie, one unrevoked session row, and Redis failure counter deleted (PTTL -2, no lock). Check current browser-session resolution separately: the password-change arm resolves the session; the deactivated-account arm does not. Revoke each test session, verify no active rows, remove the scoped trigger/function and dispose of both containers. Do not print passwords, hashes, session cookies or connection credentials.
- A successful characterization means reproducing the existing difference, not acceptance of the target safety contract. This is not a real authorization-code exchange, access/refresh token issuance, a deployed endpoint, cross-process race, exact synthetic clock replay, or a target versioned transaction. The advisory gate only exists in the fresh test database. Replace the deliberately legacy behavioral assertions with target rejection assertions when the separately gated target implementation lands; do not change runtime, deployment, frozen vectors, evidence classifications or stage gates in this baseline.

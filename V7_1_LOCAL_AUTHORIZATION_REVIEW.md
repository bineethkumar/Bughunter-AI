# v7.1 — Offline local-lab authorization evidence review

**Status:** deterministic review/intake foundation. **Not** live IDOR detection, authenticated replay, or proof that Juice Shop contains a particular vulnerability.

This integrates the existing v6.2 application policy evaluator and v6.3 evidence-grounded reasoning with the **Needs Review** findings inbox. It does not add an LLM planner or operate two-account sessions. The separate BugHunt-LiveBrowser project remains a bounded, read-only Juice Shop browser observer.

## Trust boundary

- The new endpoints accept ONLY an explicitly approved **Internal lab** program with the sole allowed hostname `127.0.0.1` and automation marked Permitted. They do not accept target URLs.
- Observations must conform to the existing strict v6.2 abstract event schema. Actor/resource IDs are fictional labels; record fingerprints are SHA-256-shaped values, not raw bodies.
- Preview does not store or change data. Submission requires a separate human acknowledgment and revalidates current policy and model.
- **Only** `review_priority` resource observations (verified denial expectation, matching server-attested record and owner/permitted control, no conflicting evidence) enter the findings queue.
- Findings are **Info / Low confidence / Needs Review**, never automatically Confirmed or Reported. No AI-generated assertion of exploitation or impact.
- The event's original fingerprints, raw request headers, cookies, credentials, response bodies and browser traces are not stored by this intake.
- No browser navigation, login, request replay, or external network requests are performed by the new endpoints.

## Manual evaluation on Windows

1. Update BugHunt from GitHub after this PR has been reviewed and merged: `git pull origin main`. Restart the secure BugHunt app.
2. Create and authorize a local `Internal lab` program for exact hostname `127.0.0.1`, with no exclusions and automation policy `Permitted`. The new authorization evaluation is *offline*; Juice Shop does not need to be running to inspect the bundled synthetic example.
3. Open **Application intelligence**. Choose the same lab program, click **Load synthetic example**, then **Save policy model**.
4. Open **Local browser lab**. Under **Offline authorization review**, click **Refresh policy models**, and select the saved synthetic model.
5. Click **Load fictional sample observations**. Review the JSON: the owner control, another user's fabricated matching record, a proper denial, public access, and a generic 200 response.
6. Click **Evaluate offline**. You should see **one review_priority case**. The permitted owner and public access, proper denial, and ambiguous generic 200 should **not** become review-priority cases.
7. If you intend to save this deliberately synthetic example, check the acknowledgement and click **Send review-priority leads to Findings**. The new entry appears under **Findings → Needs Review**, source **Offline Lab Authorization**. Do not mark it Confirmed: it is fictional.
8. Rerun the same submission; the potential duplicate is deduplicated. Add a counterevidence label like `{"observation_id":"b_private_leak","code":"cached_response_possible"}`; the candidate should be downgraded and no new finding added.

## Developer checks

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
.\.venv\Scripts\python.exe -m benchmark.reasoning_runner
.\.venv\Scripts\python.exe -m benchmark.reasoning_runner --patched
```

## What remains before any real finding claim?

The separate browser must eventually collect **verified**, independent observations from test identities in an isolated training environment. Ground truth must be documented independently, and controls must rule out shared access, stale browser state and generic responses. A human reviewer must determine whether any server-side authorization violation exists. The current browser remains unauthenticated and read-only; this release **does not** bridge that remaining gap.

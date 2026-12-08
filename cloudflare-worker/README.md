# Cloudflare Worker watchdog for AnyRouter check-in

This Worker is an independent backup scheduler for the existing GitHub Actions workflow. It does not perform AnyRouter authentication itself and does not store AnyRouter cookies.

## Schedule

Cloudflare Cron Triggers use UTC. The configured dashboard schedule is:

- `10,25,40,55 0-2 * * *` = every 15 minutes from 08:10 through 10:55 Beijing time.

At each check, the Worker queries runs for workflow ID `261110647`. **Only runs created at or after 08:00 Beijing time count for the current day's check-in.** A successful run before 08:00 is not sufficient: AnyRouter's check-in day rolls over at 08:00 Beijing, so a midnight run can reflect the previous UTC day and must not suppress the fallback.

- If a run after 08:00 Beijing has succeeded, it skips dispatch.
- If a run after 08:00 Beijing is queued or in progress, it skips dispatch.
- Otherwise (including when an earlier pre-08:00 run succeeded or a later run failed), it triggers `workflow_dispatch`.

The Worker uses Beijing calendar dates (UTC+8) and the 08:00 Beijing eligibility boundary.

## Deploy from the Cloudflare dashboard (no custom domain required)

1. Open Cloudflare Dashboard → **Workers & Pages** → **Create** → **Create Worker**.
2. Name it `anyrouter-checkin-watchdog` and deploy the starter Worker.
3. Open **Edit code**, replace the starter code with the complete contents of `src/index.js`, then **Save and deploy**.
4. Open **Settings → Variables and Secrets** (or **Bindings → Variables and Secrets**, depending on the dashboard layout).
5. Add a secret named `GITHUB_TOKEN`. Do not add it as a plain-text variable and do not put it in this repository.
6. Create a GitHub fine-grained personal access token for only `fizzzi/anyrouter-check-in` with:
   - **Actions: Read and write**
   - **Contents: Read-only**
   No other repository permissions are required for this Worker.
7. Paste the token directly into the Cloudflare Worker secret field and save.
8. Open **Settings → Triggers → Cron Triggers** and add:
   - `10,25,40,55 0-2 * * *`
9. Check the Worker URL ending in `/health`. It should return JSON with `"ok": true`.
10. Open **Workers Logs / Observability** after the next trigger. Expected messages include:
    - `Skip dispatch: today's run ... already succeeded`, or
    - `GitHub workflow_dispatch accepted (HTTP 204)`.

## Important

- Keep the existing GitHub Actions cron enabled during initial setup. The Worker is a backup and avoids duplicate dispatches when it sees a successful or active run for the current Beijing date.
- Do not disable the GitHub schedule until the Worker has been deployed, its secret and both Cron Triggers are configured, and at least one Worker invocation has been confirmed in logs.
- The Worker never reads or writes AnyRouter credentials. Existing GitHub Secrets remain unchanged. The check-in script also rejects a bare `checked_in_today=true` status before 08:00 Beijing unless an explicit record for the Beijing date exists.
- If the GitHub token is revoked or expires, the Worker cannot dispatch; inspect Worker logs for HTTP 401/403.
- A successful HTTP 204 means GitHub accepted the dispatch, not that the AnyRouter check-in itself succeeded. Continue to verify the GitHub Actions job and the AnyRouter daily record.

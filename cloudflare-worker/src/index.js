const GITHUB_OWNER = "fizzzi";
const GITHUB_REPO = "anyrouter-check-in";
const WORKFLOW_ID = 261110647;
const BRANCH = "main";
const API_VERSION = "2022-11-28";

function beijingDayStartUtc(now = new Date()) {
  // China Standard Time is UTC+8 year-round.
  const beijing = new Date(now.getTime() + 8 * 60 * 60 * 1000);
  return Date.UTC(
    beijing.getUTCFullYear(),
    beijing.getUTCMonth(),
    beijing.getUTCDate(),
  ) - 8 * 60 * 60 * 1000;
}

function beijingDate(now = new Date()) {
  return new Date(now.getTime() + 8 * 60 * 60 * 1000)
    .toISOString()
    .slice(0, 10);
}

function beijingCheckinStartUtc(now = new Date()) {
  // AnyRouter's daily check-in becomes available at 08:00 Beijing (00:00 UTC).
  return new Date(beijingDayStartUtc(now) + 8 * 60 * 60 * 1000).toISOString();
}

async function githubRequest(path, token, options = {}) {
  return fetch(`https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}${path}`, {
    ...options,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": API_VERSION,
      "User-Agent": "anyrouter-checkin-cloudflare-watchdog",
      ...(options.headers || {}),
    },
  });
}

async function runWatchdog(cron, env) {
  const token = env.GITHUB_TOKEN;
  if (!token) {
    console.error("[watchdog] Missing GITHUB_TOKEN Worker secret");
    return;
  }

  const today = beijingDate();
  const checkinStart = beijingCheckinStartUtc();
  console.log(`[watchdog] cron=${cron || "unknown"} Beijing date=${today}`);
  console.log(`[watchdog] Only runs created at or after 08:00 Beijing count as today's check-in attempt (${checkinStart})`);

  // Runs before 08:00 Beijing can only reflect the previous UTC check-in day.
  // They must never suppress the 08:10+ fallback dispatch.
  const listResponse = await githubRequest(
    `/actions/workflows/${WORKFLOW_ID}/runs?branch=${BRANCH}&per_page=100`,
    token,
  );

  if (!listResponse.ok) {
    console.error(`[watchdog] Cannot list workflow runs: HTTP ${listResponse.status}`);
    console.error((await listResponse.text()).slice(0, 1000));
    return;
  }

  const list = await listResponse.json();
  const todayRuns = (list.workflow_runs || []).filter(
    (run) => run.created_at >= checkinStart && run.head_branch === BRANCH,
  );

  const completed = todayRuns.find(
    (run) => run.conclusion === "success",
  );
  if (completed) {
    console.log(
      `[watchdog] Skip dispatch: today's run #${completed.run_number} already succeeded (event=${completed.event})`,
    );
    return;
  }

  const active = todayRuns.find(
    (run) => run.status === "queued" || run.status === "in_progress",
  );
  if (active) {
    console.log(
      `[watchdog] Skip dispatch: today's run #${active.run_number} is ${active.status}`,
    );
    return;
  }

  console.log(
    `[watchdog] No successful or active run found for ${today}; dispatching workflow`,
  );

  const dispatchResponse = await githubRequest(
    `/actions/workflows/${WORKFLOW_ID}/dispatches`,
    token,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ref: BRANCH }),
    },
  );

  if (dispatchResponse.status === 204) {
    console.log("[watchdog] GitHub workflow_dispatch accepted (HTTP 204)");
    return;
  }

  console.error(
    `[watchdog] workflow_dispatch failed: HTTP ${dispatchResponse.status}`,
  );
  console.error((await dispatchResponse.text()).slice(0, 1000));
}

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(runWatchdog(controller.cron, env));
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "anyrouter-checkin-watchdog",
        scheduleTimezone: "UTC",
        beijingDate: beijingDate(),
        note: "Cron invocations are visible in Cloudflare Workers Logs.",
      });
    }
    return new Response("Not found", { status: 404 });
  },
};

"""Tests for code-review-template v5.14.0 (owner direction 12-01, with
ci-template v1.64): the merge queue.

  T. The text: merge_group (checks_requested) in `on:`; the workflow
     concurrency group keeps merge_group out of the PR's group; the gate's
     `if:` and name exclude merge_group; the `queue` job runs on merge_group
     alone and is named `Code Review (codex)` only there.
  E. The `if:` and name of every job, evaluated for merge_group and for
     pull_request_target events: on merge_group only `queue` runs and it
     alone is named `Code Review (codex)`; on a pull request event `queue`
     never runs and is never named it, and the gate's v5.13.0 behaviour
     stands.
  Q. The queue step, run under bash with a fake curl that answers from a
     table (nothing reaches the network): an open, non-draft PR on the
     queue base, no hold, and $REVIEWER's latest decisive review of its
     head APPROVED with a body passes; every other case FAILS CLOSED: no
     reviewer, a bad queue ref, a closed PR, a draft, a hold, another base,
     an approval of an older head, a later REQUEST_CHANGES, a dismissed
     approval, another reviewer's approval, an empty body, an HTTP error,
     an unreadable review list. The token never reaches the output.

Run: python3 -I software/templates/github-actions/testdata/code-review-v5140-tests.py
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SRC = (HERE.parent / "code-review.yml").read_text()
TOKEN = "<fake-token-0123456789>"
FAILS = 0


def check(ok, what):
    global FAILS
    print(f"{'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILS += 1


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def jobs():
    body = SRC.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  ([a-z][a-z-]*):\n", "\n" + body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def block(text, key):
    """A job's `key:` value, folded (>-) or inline, lines stripped and joined by \\n."""
    m = re.search(rf"\n    {key}: >-\n((?:      [^\n]*\n)+)", "\n" + text)
    if m:
        return "\n".join(l.strip() for l in m.group(1).splitlines())
    m = re.search(rf"\n    {key}: ([^\n]*)\n", "\n" + text)
    return m.group(1).strip() if m else None


def evaluate(expr, ctx):
    """GitHub's expression subset these jobs use, by text substitution."""
    e = expr.strip()
    if e.startswith("${{") and e.endswith("}}"):
        e = e[3:-2]
    e = e.replace("\n", " ")
    e = re.sub(r"startsWith\(([a-z_.]+), '([^']*)'\)",
               lambda m: repr(str(ctx.get(m.group(1), "")).startswith(m.group(2))), e)
    e = re.sub(r"contains\(([a-z_.*]+), '([^']*)'\)", lambda m: repr(m.group(2) in ctx.get(m.group(1), [])), e)
    e = re.sub(r"(always|cancelled)\(\)", lambda m: repr(ctx[m.group(1) + "()"]), e)

    def ref(m):
        return repr(ctx.get(m.group(0), ""))
    # Outside string literals only: 'https://github.com' is no context.
    parts = re.split(r"('[^']*')", e)
    e = "".join(s if s.startswith("'") else re.sub(r"\b(github|needs)\.[A-Za-z_.]+[A-Za-z_]", ref, s) for s in parts)
    e = e.replace("&&", " and ").replace("||", " or ").replace("!=", " NE ").replace("==", " EQ ")
    e = re.sub(r"!(?!=)", " not ", e).replace(" NE ", " != ").replace(" EQ ", " == ")
    e = e.replace("true", "True").replace("false", "False")
    return eval(e, {"__builtins__": {}})


def main():
    J = jobs()
    # T
    # v5.14.1: line 1 moves on; T1 accepts v5.14.0 or a later version.
    check(re.match(r"# code-review-template: v5\.(14\.\d+|(1[5-9]|[2-9]\d)\.\d+) ", SRC) is not None,
          "T1 line 1 is v5.14.0 or later")
    on = SRC.split("\non:\n", 1)[1].split("\n\n", 1)[0]
    check("\n  merge_group:\n    types: [checks_requested]" in "\n" + on, "T2 on: takes merge_group (checks_requested)")
    # v5.14.7: `unlabeled` too (code-review-v5147-tests.py).
    check(re.search(r"pull_request_target:\n    types: \[opened, reopened, synchronize, labeled, (unlabeled, )?ready_for_review\]", on) is not None,
          "T3 pull_request_target is unchanged (v5.14.7: unlabeled added)")
    m = re.search(r"\nconcurrency:\n  group: \$\{\{ (.*) \}\}\n", SRC)
    check(m is not None and "github.event_name != 'merge_group'" in m.group(1), "T4 the workflow group keeps merge_group out of the PR group")
    if m:
        g = m.group(1).replace("format('code-review-pr-{0}', github.event.pull_request.number)", "'pr'") \
                      .replace("format('code-review-run-{0}', github.run_id)", "'run'")
        mg = {"github.server_url": "https://github.com", "github.event_name": "merge_group", "github.event.action": "checks_requested"}
        check(evaluate(g, mg) == "run", "T5 a merge_group run is alone in its run-id group: no queue entry cancels another")
        got = evaluate(g, dict(mg, **{"github.event_name": "pull_request_target", "github.event.action": "synchronize"}))
        check(got == "pr",
              "T6 a pull request's head event keeps the PR group")
    check(list(J)[-1] == "queue", "T7 the queue job is the last job")
    q = J.get("queue", "")
    check(block(q, "if") == "github.event_name == 'merge_group'", "T8 the queue job runs on merge_group alone")
    check(re.search(r"\n    runs-on: ubuntu-latest\n", q) is not None, "T9 the queue job runs on a hosted runner")
    check("needs:" not in q, "T10 the queue job needs no review job")
    check("\n      pull-requests: read\n" in q and "write" not in q.split("steps:", 1)[0], "T11 the queue job's token reads, never writes")

    # E
    base = {"github.server_url": "https://github.com", "github.repository": "o/r", "always()": True, "cancelled()": False}
    pr_cases = []
    for fork in (False, True):
        for draft in (False, True):
            for action in ("opened", "synchronize", "labeled", "reopened"):
                pr_cases.append(dict(base, **{
                    "github.event_name": "pull_request_target", "github.event.action": action,
                    "github.event.pull_request.draft": draft, "github.event.pull_request.state": "open",
                    "github.event.pull_request.head.repo.full_name": "fork/r" if fork else "o/r",
                    "github.event.label.name": "code-review", "github.event.pull_request.labels.*.name": ["code-review", "task:ready"],
                    "needs.scope.result": "success", "needs.review.outputs.agent": "codex"}))
    mg = dict(base, **{"github.event_name": "merge_group", "github.event.action": "checks_requested",
                       "needs.scope.result": "skipped", "needs.review.outputs.agent": ""})

    def runs(job, ctx):
        cond = block(J[job], "if")
        return True if cond is None else bool(evaluate(cond, ctx))

    def name(job, ctx):
        n = block(J[job], "name")
        return evaluate(n, ctx) if n and n.startswith("${{") else n

    ran = [j for j in J if runs(j, mg)]
    check(ran == ["queue"], f"E1 on merge_group only the queue job runs ({ran})")
    named = [j for j in J if name(j, mg) == "Code Review (codex)"]
    check(named == ["queue"], f"E2 on merge_group only the queue job is named Code Review (codex) ({named})")
    check(name("gate", mg) == "Code Review (not requested)", "E3 the skipped gate on merge_group is Code Review (not requested)")
    bad = [c for c in pr_cases if runs("queue", c) or name("queue", c) == "Code Review (codex)"]
    check(not bad, f"E4 on a pull request event the queue job never runs nor carries the required name ({len(pr_cases)} cases)")
    gate_bad = [c for c in pr_cases if c["github.event.pull_request.head.repo.full_name"] == "fork/r"
                and not c["github.event.pull_request.draft"] and not (runs("gate", c) and name("gate", c) == "Code Review (codex)")]
    check(not gate_bad, "E5 a fork head's non-draft pull request still runs the gate as Code Review (codex)")

    # Q
    step = "      - name: Require an allowlisted approval of the queued PR's head\n        run: |\n"
    if q.count(step) != 1:
        fatal("the queue step is not in the queue job exactly once")
    lines = []
    for l in q.split(step, 1)[1].split("\n"):
        if l.strip() and not l.startswith("          "):
            break
        lines.append(l[10:])
    script = "\n".join(lines) + "\n"
    check("set -euo pipefail" in script, "Q0 the step runs under set -euo pipefail")

    H, OLD, QS = "a" * 40, "b" * 40, "c" * 40
    m = re.search(r"\n  CODEX_ATTEMPT_JQ: \|\n((?:    [^\n]*\n|\n)+?)(?=  \S|\S)", SRC)
    ATTEMPT_JQ = "".join(l[4:] + "\n" for l in m.group(1).split("\n")) if m else ""
    qref = f"refs/heads/gh-readonly-queue/main/pr-7-{QS}"

    def pr(**kw):
        # v5.16.0: the queue job reads the PR's author (approval_of), so the PR names one.
        d = {"state": "open", "draft": False, "base": {"ref": "main"}, "head": {"sha": H}, "labels": [{"name": "task:ready"}],
             "user": {"login": "lane-author"}}
        d.update(kw)
        return d

    def rv(i, state, user="codex-bot", sha=H, body="LGTM", dismissed=False, at=None):
        r = {"id": i, "state": state, "user": {"login": user}, "commit_id": sha, "body": body,
             "submitted_at": at or f"2026-12-01T00:00:{i:02d}Z"}
        if dismissed:
            r["dismissed"] = True
        return r

    def run(table, reviewer="codex-bot", ref=qref, base_ref="refs/heads/main", sha=QS):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "bin").mkdir()
            (d / "table.json").write_text(json.dumps(table))
            curl = d / "bin" / "curl"
            curl.write_text(FAKE_CURL)
            curl.chmod(0o755)
            (d / "step.sh").write_text(script)
            env = {"PATH": f"{d / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}", "TABLE": str(d / "table.json"),
                   "GH_API_TOKEN": TOKEN, "REVIEWER": reviewer, "REPO_API": "https://api.github.com/repos/o/r",
                   "QUEUE_REF": ref, "QUEUE_BASE": base_ref, "QUEUE_SHA": sha, "FAKE_TOKEN": TOKEN,
                   # v5.14.2: this run (99, workflow 5) and the attempt reader.
                   "GITHUB_RUN_ID": "99", "CODEX_ATTEMPT_JQ": ATTEMPT_JQ}
            p = subprocess.run(["bash", "--noprofile", "--norc", "-e", str(d / "step.sh")], cwd=d, env=env,
                               capture_output=True, text=True, timeout=60)
            return p.returncode, p.stdout + p.stderr

    def table(p, reviews):
        t = {"/pulls/7": [200, p],
             # v5.14.2: no other run on the head (code-review-v5142-tests.py
             # runs the attempt and lineage readers).
             "/actions/runs/99": [200, {"workflow_id": 5}],
             f"/actions/workflows/5/runs?head_sha={H}&per_page=100": [200, {"total_count": 0, "workflow_runs": []}]}
        pages = [reviews[i:i + 100] for i in range(0, len(reviews), 100)] + [[]]
        for i, page in enumerate(pages, 1):
            t[f"/pulls/7/reviews?per_page=100&page={i}"] = [200, page]
        return t

    def case(label, tbl, want_pass, want=(), **kw):
        rc, out = run(tbl, **kw)
        ok = (rc == 0) == want_pass and all(w in out for w in want) and TOKEN not in out
        check(ok, label)
        if not ok:
            print("    rc", rc, "\n    " + out.replace("\n", "\n    "))

    A = [rv(1, "APPROVED")]
    case("Q1 an open PR on the queue base, approved at its head: pass", table(pr(), A), True, ["codex-bot approved " + H])
    case("Q2 CODEX_REVIEWER unset: fail", table(pr(), A), False, ["CODEX_REVIEWER is not set"], reviewer="")
    case("Q3 a queue ref with no PR number: fail", table(pr(), A), False, ["names no pull request"],
         ref="refs/heads/gh-readonly-queue/main/x-7")
    case("Q4 a queue ref on another base: fail", table(pr(), A), False, ["not on the queue base"],
         ref=f"refs/heads/gh-readonly-queue/dev/pr-7-{QS}")
    case("Q5 no queue commit: fail", table(pr(), A), False, ["no queue commit"], sha="")
    case("Q6 a closed PR: fail", table(pr(state="closed"), A), False, ["not open"])
    case("Q7 a draft: fail", table(pr(draft=True), A), False, ["draft"])
    case("Q8 a draft flag unread: fail", table({k: v for k, v in pr().items() if k != "draft"}, A), False, ["draft"])
    case("Q9 another base: fail", table(pr(base={"ref": "dev"}), A), False, ["not the queue base"])
    case("Q10 needs-owner: fail", table(pr(labels=[{"name": "needs-owner"}]), A), False, ["on hold (needs-owner)"])
    case("Q11 needs-coordinator: no hold since v5.14.4, pass", table(pr(labels=[{"name": "needs-coordinator"}]), A), True)
    case("Q12 labels unread: fail", table(pr(labels=None), A), False, ["cannot read the labels"])
    case("Q13 an approval of an older head only: fail", table(pr(), [rv(1, "APPROVED", sha=OLD)]), False, ["no codex-bot approval"])
    case("Q14 an approval, then changes requested on the head: fail",
         table(pr(), [rv(1, "APPROVED"), rv(2, "CHANGES_REQUESTED")]), False, ["requested changes"])
    case("Q15 changes requested, then an approval on the head: pass",
         table(pr(), [rv(1, "CHANGES_REQUESTED"), rv(2, "APPROVED")]), True)
    case("Q16 a dismissed approval: fail", table(pr(), [rv(1, "APPROVED", dismissed=True)]), False, ["no codex-bot approval"])
    case("Q17 another login's approval: fail", table(pr(), [rv(1, "APPROVED", user="someone")]), False, ["no codex-bot approval"])
    case("Q18 an approval with an empty body: fail", table(pr(), [rv(1, "APPROVED", body=" \n")]), False, ["empty body"])
    case("Q19 a COMMENTED review after the approval is no verdict: pass",
         table(pr(), [rv(1, "APPROVED"), rv(2, "COMMENTED")]), True)
    case("Q20 no reviews: fail", table(pr(), []), False, ["no codex-bot approval"])
    t = table(pr(), A)
    t["/pulls/7"] = [404, {"message": "Not Found"}]
    case("Q21 the PR answers 404: fail", t, False, ["HTTP 404"])
    t = table(pr(), A)
    t["/pulls/7/reviews?per_page=100&page=1"] = [500, {}]
    case("Q22 the reviews answer 500: fail", t, False, ["HTTP 500"])
    t = table(pr(), A)
    t["/pulls/7/reviews?per_page=100&page=1"] = [200, {"message": "x"}]
    case("Q23 the reviews are not a list: fail", t, False, ["not a list"])
    many = [rv(i, "COMMENTED", at=f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}Z") for i in range(1, 101)] + \
           [rv(101, "APPROVED", at="2026-12-01T01:00:00Z")]
    case("Q24 the approval on page 2 is read: pass", table(pr(), many), True)
    bad_head = pr(head={"sha": "nope"})
    case("Q25 an unreadable head: fail", table(bad_head, A), False, ["cannot read the head"])

    print(f"{'ALL PASS' if not FAILS else f'{FAILS} FAILED'} (code-review v5.14.0)")
    sys.exit(1 if FAILS else 0)


FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
out = a[a.index("-o") + 1]
url = a[-1]
auth = [a[i + 1] for i, x in enumerate(a) if x == "-H" and a[i + 1].startswith("Authorization:")]
if auth != ["Authorization: token " + os.environ["FAKE_TOKEN"]]:
    sys.exit(22)
path = url.split("/repos/o/r", 1)[1]
code, body = json.load(open(os.environ["TABLE"])).get(path, [404, {"message": "no " + path}])
open(out, "w").write(json.dumps(body))
sys.stdout.write(str(code))
'''

main()

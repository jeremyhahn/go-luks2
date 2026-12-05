package workflows

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const codeReviewWorkflow = ".github/workflows/code-review.yml"

// codeReview is code-review.yml, or a skip in a tree that strips it at
// publish (readUnlessStripped: a tree that must carry it still fails).
func codeReview(t *testing.T) string {
	t.Helper()
	cr, ok := readUnlessStripped(t, codeReviewWorkflow)
	if !ok {
		t.Skipf("%s is stripped at publish", codeReviewWorkflow)
	}
	return cr
}

// workflowEnv is a workflow-level env value of code-review.yml.
func workflowEnv(t *testing.T, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^  `+name+`: '([^']*)'$`).FindAllStringSubmatch(codeReview(t), -1)
	if len(m) != 1 {
		t.Fatalf("%s: want one %s, found %d", codeReviewWorkflow, name, len(m))
	}
	return m[0][1]
}

// workflowEnvBlock returns the workflow env value name written as a literal
// block scalar (`name: |`), its lines unindented, as GitHub hands it to a step.
func workflowEnvBlock(t *testing.T, name string) string {
	t.Helper()
	cr := codeReview(t)
	m := regexp.MustCompile(`(?m)^  `+name+`: \|\n`).FindAllStringIndex(cr, -1)
	if len(m) != 1 {
		t.Fatalf("%s: want one block %s, found %d", codeReviewWorkflow, name, len(m))
	}
	var b strings.Builder
	for _, l := range strings.SplitAfter(cr[m[0][1]:], "\n") {
		if l != "\n" && !strings.HasPrefix(l, "    ") {
			break
		}
		b.WriteString(strings.TrimPrefix(l, "    "))
	}
	v := strings.TrimRight(b.String(), "\n") + "\n"
	if strings.TrimSpace(v) == "" {
		t.Fatalf("%s: %s is empty", codeReviewWorkflow, name)
	}
	return v
}

// nonCodePaths is NON_CODE_PATHS, compiled as the extended regex `grep -E`
// reads it.
func nonCodePaths(t *testing.T) *regexp.Regexp {
	t.Helper()
	re, err := regexp.CompilePOSIX(workflowEnv(t, "NON_CODE_PATHS"))
	if err != nil {
		t.Fatalf("NON_CODE_PATHS: %v", err)
	}
	return re
}

// livePR is PR 1's live body into main of o/r: its author and head repository.
func livePR(head, author, repo string) string {
	return `{"base":{"ref":"main","repo":{"full_name":"o/r"}},"head":{"sha":"` + head + `","repo":{"full_name":"` + repo +
		`"}},"user":{"login":"` + author + `"},"labels":[]}`
}

// Codex P1: a workflow controls credentials and merge enforcement. Workflows
// are configuration (NON_CODE_PATHS), so only a trusted author's PR from this
// repository skips the review; a workflow change by an untrusted author or
// from a fork is never exempt.
func TestNoReviewPathsNeverExemptAWorkflow(t *testing.T) {
	re := nonCodePaths(t)
	nonCode := []string{"docs/a.md", "docs/x/y.txt", "README.md", ".github/actionlint.yaml", ".gitea/x.yml",
		"changelog.d/1.md", ".github/workflows/ci.yml", ".github/dependabot.yml", "LICENSE", ".gitignore"}
	for _, f := range workflowFiles(t) {
		nonCode = append(nonCode, rel(t, f))
	}
	for _, p := range nonCode {
		if !re.MatchString(p) {
			t.Errorf("NON_CODE_PATHS calls %s code", p)
		}
	}
	for _, p := range []string{"main.go", "go.mod", "go.sum", "Makefile", "scripts/x.sh", ".github/allowed_signers", "x.md/y.go"} {
		if re.MatchString(p) {
			t.Errorf("NON_CODE_PATHS calls the code %s documentation or configuration", p)
		}
	}
	head, base := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, c := range []struct{ name, author, repo string }{
		{"an outside author", "outsider", "o/r"},
		{"a fork", "go-luks2-agent[bot]", "x/r"},
		{"dependabot", "dependabot[bot]", "o/r"},
	} {
		fix := map[string]string{
			"_compare_" + base + "..." + head: `{"files":[{"filename":".github/workflows/release.yml"}]}`,
			"_pulls_1":                        livePR(head, c.author, c.repo),
			"_pulls_1_reviews":                `[]`,
		}
		// v5.14.7: a workflow file matches REVIEWED_PATHS, so it is never a
		// no-code change; off a row PR it is not reviewed, and fails.
		code, out := runGateWith(t, head, fix, "HEAD_REF=feature/x")
		if code == 0 || !strings.Contains(out, "a workflow, release or excluded file is reviewed like code") {
			t.Errorf("%s: a workflow change with no review passes the gate: exit %d\n%s", c.name, code, out)
		}
	}
}

// runScope runs the scope job's step with InfoSec's guard stubbed to pass
// (python3 on PATH writes true to GUARD_RESULT) and returns its skip output.
func runScope(t *testing.T) string {
	t.Helper()
	cr := codeReview(t)
	i := strings.Index(cr, "        id: scope\n")
	if i < 0 {
		t.Fatalf("%s: no scope step", codeReviewWorkflow)
	}
	step := cr[i:]
	j := strings.Index(step, "run: |\n")
	k := strings.Index(step, "\n  review:\n")
	if j < 0 || k < j {
		t.Fatalf("%s: no scope run script", codeReviewWorkflow)
	}
	var script strings.Builder
	for _, l := range strings.Split(step[j+len("run: |\n"):k], "\n") {
		script.WriteString(strings.TrimPrefix(l, "          ") + "\n")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	stub := "#!/usr/bin/env bash\ncat >/dev/null\nprintf true > \"$GUARD_RESULT\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(stub), 0o700); err != nil { //nolint:gosec // a test stub on PATH
		t.Fatal(err)
	}
	path, output := filepath.Join(dir, "scope.sh"), filepath.Join(dir, "output")
	if err := os.WriteFile(path, []byte(script.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GITHUB_OUTPUT="+output, "GITHUB_STEP_SUMMARY=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("scope step: %v\n%s", err, out)
	}
	b, err := os.ReadFile(output) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^skip=(.*)$`).FindSubmatch(b)
	if m == nil {
		t.Fatalf("scope step wrote no skip output: %q", b)
	}
	return string(m[1])
}

// TestScopeSkipNeverSuppressesAWorkflowReview: whatever the scope job wrote,
// a workflow change by an untrusted author or from a fork still needs a Codex
// approval, while a trusted author's workflow change from this repository
// passes; a code change is reviewed only on a SPEC row PR, and on any other
// PR the gate fails and says why (Codex P1, #490).
func TestScopeSkipNeverSuppressesAWorkflowReview(t *testing.T) {
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("timeout not installed")
	}
	// A go-luks2 local fix pending upstream (template v5.12.18): the real
	// scope step never skips the review of a change the guard cleared under
	// .github/workflows/ or .github/actions/.
	skip := runScope(t)
	if skip != "false" {
		t.Errorf("the scope step skips the review of a workflow change: skip=%q, want false", skip)
	}
	head, base := strings.Repeat("a", 40), strings.Repeat("b", 40)
	fix := map[string]string{
		"_compare_" + base + "..." + head: `{"files":[{"filename":".github/workflows/ci.yml"},{"filename":"docs/a.md"}]}`,
		"_pulls_1_reviews":                `[]`,
	}
	// v5.14.7: a workflow file matches REVIEWED_PATHS, so a workflow change
	// is never no-code, even a trusted author's: it is reviewed like code.
	code, out := runGateWith(t, head, fix, "HEAD_REF=feature/x")
	if code == 0 || !strings.Contains(out, "a workflow, release or excluded file is reviewed like code") {
		t.Errorf("the gate passes a trusted workflow change with no review (scope skip=%s): exit %d\n%s", skip, code, out)
	}
	fix["_pulls_1"] = livePR(head, "outsider", "o/r")
	code, out = runGateWith(t, head, fix, "HEAD_REF=feature/x", "SCOPE_SKIP="+skip)
	if code == 0 || !strings.Contains(out, "a workflow, release or excluded file is reviewed like code") {
		t.Errorf("the gate passes an outside author's workflow change with no review (scope skip=%s): exit %d\n%s", skip, code, out)
	}
	delete(fix, "_pulls_1")
	fix["_compare_"+base+"..."+head] = `{"files":[{"filename":"main.go"}]}`
	code, out = runGateWith(t, head, fix, "HEAD_REF=feature/x")
	if code == 0 || !strings.Contains(out, "not a SPEC row PR") {
		t.Errorf("the gate does not refuse a code change off a row PR: exit %d\n%s", code, out)
	}
	code, out = runGateWith(t, head, fix)
	if code == 0 || !strings.Contains(out, "at least one is code") {
		t.Errorf("the gate does not ask for a Codex approval of a code change on a row PR: exit %d\n%s", code, out)
	}
}

// gateGetAll is the gate step's get_all function, as the workflow has it.
func gateGetAll(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?ms)^( +)get_all\(\) \{.*?^( +)\}$`).
		FindString(codeReview(t))
	if m == "" {
		t.Fatalf("%s: no get_all function", codeReviewWorkflow)
	}
	return m
}

func runGetAll(t *testing.T, mode string) (int, string) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
	script := `set -euo pipefail
FORGE=github
fail() { echo "fail: $*" >&2; exit 3; }
get() {
  case "$1" in
    *page=1) echo '[1]' ;;
    *page=2)
      case "$MODE" in
        fail) fail "GET $1 answered HTTP 502" ;;
        empty) : ;;
        *) echo '[2]' ;;
      esac ;;
    *) echo '[]' ;;
  esac
}
` + gateGetAll(t) + `
all=$(get_all "/pulls/1/reviews?") || fail "cannot read the reviews"
echo "all=$all"
`
	path := filepath.Join(t.TempDir(), "get_all.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Env = append(os.Environ(), "MODE="+mode)
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(out)
}

// Codex P1: a failed page read stops get_all; it never returns the
// earlier pages as if they were all.
func TestGateGetAllPropagatesAFailedPage(t *testing.T) {
	if code, out := runGetAll(t, "ok"); code != 0 || !strings.Contains(out, "all=[1,2]") {
		t.Errorf("two pages: exit %d, output %q; want 0 and all=[1,2]", code, out)
	}
	for _, mode := range []string{"fail", "empty"} {
		code, out := runGetAll(t, mode)
		if code == 0 || strings.Contains(out, "all=") {
			t.Errorf("page 2 %s: exit %d, output %q; want a failure and no pages", mode, code, out)
		}
	}
}

// gateStep is the gate's one step, the last in code-review.yml.
func gateStep(t *testing.T) string {
	t.Helper()
	cr := codeReview(t)
	i := strings.Index(cr, "- name: Require a Codex approval of the head, or a no-review change")
	if i < 0 {
		t.Fatalf("%s: no gate step", codeReviewWorkflow)
	}
	// v5.12.7 put the twin handoff step after the gate step: the gate step
	// ends where the next step (or job) begins.
	g := cr[i:]
	if j := regexp.MustCompile(`(?m)^      - name: |^  [a-z]`).FindStringIndex(g[1:]); j != nil {
		g = g[:j[0]+1]
	}
	return g
}

// foldedSteps are the hosted supersede, scope and gate jobs' steps that
// code-review-template v5.13.0 also carries in the codex review job, their
// run bodies "byte-for-byte the hosted jobs'".
var foldedSteps = []string{
	"Cancel this PR's runs on an older head",
	"Does the change touch code, and is it a SPEC row PR?",
	"Is the change CI/SDLC-only and inside InfoSec's guard?",
	"Require a Codex approval of the head, or a no-review change",
	"Re-run a newer twin's failed gate on this head",
}

// TestFoldedStepsEqualTheHostedJobs: each folded step's run body is the
// hosted job's, so a local fix (or the PROTECTED, CI_FILE and GATE_JOB values)
// made in one copy is made in the other.
func TestFoldedStepsEqualTheHostedJobs(t *testing.T) {
	cr := codeReview(t)
	lines := strings.Split(cr, "\n")
	bodies := map[string][]string{}
	for line, v := range runValues(cr) {
		name := stepNameAt(lines, line-1)
		bodies[name] = append(bodies[name], v)
	}
	for _, name := range foldedSteps {
		b := bodies[name]
		if len(b) != 2 {
			t.Errorf("%s: %d run blocks of step %q, want 2 (the hosted job's and the codex job's)", codeReviewWorkflow, len(b), name)
			continue
		}
		if b[0] != b[1] {
			t.Errorf("%s: the two copies of step %q differ; apply each change to both", codeReviewWorkflow, name)
		}
	}
}

// Codex P1: a PR retargeted since the event passes nothing. The gate reads
// the live base, as the review job's skip=retargeted guards do, before the
// no-review exit and again after the wait for in-flight reviews.
func TestGateRefusesARetargetedPullRequest(t *testing.T) {
	g := gateStep(t)
	// v5.12.11: same_base checks a live PR body's base.ref against
	// $BASE_REF; holds reads the live PR and calls it.
	def := regexp.MustCompile(`(?ms)^ +same_base\(\) \{[^\n]*\n.*?^ +\}$`).FindString(g)
	if def == "" || !strings.Contains(def, ".base.ref") || !strings.Contains(def, `"$BASE_REF"`) || !strings.Contains(def, "fail ") {
		t.Fatalf("gate: no same_base reading the live base.ref against $BASE_REF:\n%s", def)
	}
	holds := regexp.MustCompile(`(?ms)^ +holds\(\) \{\n.*?^ +\}$`).FindString(g)
	if holds == "" || !strings.Contains(holds, `get "/pulls/$PR_NUM"`) || !regexp.MustCompile(`(?m)^ +same_base "\$pr"$`).MatchString(holds) {
		t.Fatalf("gate: no holds reading the live PR and its base:\n%s", holds)
	}
	exempt := strings.Index(g, `if [ "$exempt" = 1 ]; then`)
	call := regexp.MustCompile(`(?m)^ +holds$`).FindAllStringIndex(g, -1)
	if exempt < 0 || len(call) < 2 || call[0][0] > exempt {
		t.Errorf("gate: the no-review exit does not check the live base first")
	}
	twin := strings.Index(g, "twin=${twin:-$id}")
	verdict := strings.Index(g, "verdict=$(")
	if twin < 0 || verdict < twin || !regexp.MustCompile(`(?m)^ +holds$`).MatchString(g[twin:verdict]) {
		t.Errorf("gate: no live base check between the twin read and the verdict")
	}
	// Run it: a PR retargeted to another base fails, with an exempt change
	// and with an approved code change alike.
	head, base := strings.Repeat("a", 40), strings.Repeat("b", 40)
	retargeted := strings.Replace(livePR(head, "go-luks2-agent[bot]", "o/r"), `"ref":"main"`, `"ref":"dev"`, 1)
	approved := `[{"id":1,"user":{"login":"codex"},"commit_id":"` + head + `","state":"APPROVED","submitted_at":"2026-11-16T01:00:00Z"}]`
	for _, files := range []string{`[{"filename":"docs/a.md"}]`, `[{"filename":"main.go"}]`} {
		fix := map[string]string{
			"_compare_" + base + "..." + head: `{"files":` + files + `}`,
			"_pulls_1":                        retargeted,
			"_pulls_1_reviews":                approved,
		}
		code, out := runGateWith(t, head, fix)
		if code != 3 || !strings.Contains(out, "was retargeted from main to dev") {
			t.Errorf("retargeted PR, files %s: exit %d, want the gate's fail naming the retarget:\n%s", files, code, out)
		}
	}
}

// gateVerdict runs the gate's approval_of (v5.16.0, owner ruling 590) on
// reviews of head abc in a PR by go-luks2-agent[bot], with REVIEWER codex
// and no other allowlisted login, and returns the state it decides.
func gateVerdict(t *testing.T, reviews string) string {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
	fn := regexp.MustCompile(`(?ms)^ +approval_of\(\) \{.*?^ +\}$`).FindString(gateStep(t))
	if fn == "" {
		t.Fatalf("gate: no approval_of")
	}
	script := "set -euo pipefail\nfail() { echo \"fail: $*\" >&2; exit 3; }\n" + fn +
		"\napproval_of \"$(cat)\" abc 'go-luks2-agent[bot]' | jq -r '.state'\n"
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "REVIEWER=codex", "REVIEW_APPROVERS=")
	cmd.Stdin = strings.NewReader(reviews)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("approval_of: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// v5.16.0 (owner ruling 590): each allowlisted login's latest undismissed
// decisive review stands, so codex's later change request stands over its
// earlier approval, and its later APPROVED over its earlier change request
// (v5.12.18's local rule, under which that change request stood, is
// replaced by the template's).
func TestGateKeepsAStandingChangeRequest(t *testing.T) {
	rv := func(id int, state, at string, dismissed bool) string {
		d := ""
		if dismissed {
			d = `,"dismissed":true`
		}
		return fmt.Sprintf(`{"id":%d,"user":{"login":"codex"},"commit_id":"abc","state":%q,"submitted_at":%q%s}`, id, state, at, d)
	}
	for _, c := range []struct {
		name, reviews, want string
	}{
		{"approval after a change request", "[" + rv(1, "CHANGES_REQUESTED", "2026-11-16T01:00:00Z", false) + "," + rv(2, "APPROVED", "2026-11-16T02:00:00Z", false) + "]", "APPROVED"},
		{"change request after an approval", "[" + rv(1, "APPROVED", "2026-11-16T01:00:00Z", false) + "," + rv(2, "CHANGES_REQUESTED", "2026-11-16T02:00:00Z", false) + "]", "REQUEST_CHANGES"},
		{"approval after a dismissed change request", "[" + rv(1, "CHANGES_REQUESTED", "2026-11-16T01:00:00Z", true) + "," + rv(2, "APPROVED", "2026-11-16T02:00:00Z", false) + "]", "APPROVED"},
		{"approval alone", "[" + rv(2, "APPROVED", "2026-11-16T02:00:00Z", false) + "]", "APPROVED"},
		{"no review", "[]", "NONE"},
	} {
		if got := gateVerdict(t, c.reviews); got != c.want {
			t.Errorf("%s: verdict %q, want %q", c.name, got, c.want)
		}
	}
}

// Codex P1: a failed or canceled review job (a requested re-review that
// did not finish) fails the gate before it accepts an older approval; a
// skipped review job (no labels) leaves the gate as it was.
func TestGateRefusesAFailedReviewJob(t *testing.T) {
	cr := codeReview(t)
	gate := cr[strings.Index(cr, "\n  gate:\n"):]
	if !regexp.MustCompile(`(?m)^      REVIEW_RESULT: \$\{\{ needs\.review\.result \}\}$`).MatchString(gate) {
		t.Fatalf("gate: no REVIEW_RESULT from needs.review.result in its env")
	}
	g := gateStep(t)
	// v5.12.18 reads REVIEW_RESULT in an inline case, not a function.
	loc := regexp.MustCompile(`(?ms)^ +case "\$REVIEW_RESULT" in\n.*?^ +esac$`).FindStringIndex(g)
	if loc == nil {
		t.Fatalf("gate: no case on REVIEW_RESULT")
	}
	check := g[loc[0]:loc[1]]
	exempt := strings.Index(g, `if [ "$exempt" = 1 ]; then`)
	verdict := strings.Index(g, "verdict=$(")
	if loc[0] < exempt || loc[0] > verdict {
		t.Errorf("gate: the REVIEW_RESULT check is not after the no-review exit and before the verdict")
	}
	for _, c := range []struct {
		result string
		ok     bool
	}{{"failure", false}, {"cancelled", false}, {"skipped", true}, {"success", true}} { //nolint:misspell // the runner's spelling, not prose
		script := "set -euo pipefail\nfail() { echo \"fail: $*\" >&2; exit 3; }\n" + check + "\necho passed\n"
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append(os.Environ(), "REVIEW_RESULT="+c.result, "EVENT_SHA=abc")
		out, _ := cmd.CombinedOutput()
		if passed := cmd.ProcessState.ExitCode() == 0 && strings.Contains(string(out), "passed"); passed != c.ok {
			t.Errorf("review job %s: passed=%v, want %v (%s)", c.result, passed, c.ok, out)
		}
	}
	// Run the whole gate: a failed review job refuses an approved head.
	head := strings.Repeat("a", 40)
	approved := `[{"id":1,"user":{"login":"codex"},"commit_id":"` + head + `","state":"APPROVED","submitted_at":"2026-11-16T01:00:00Z"}]`
	for _, r := range []string{"failure", "cancelled"} { //nolint:misspell // the runner's spelling, not prose
		fix := map[string]string{"_pulls_1_reviews": approved}
		reviewRuns(fix, head, [][3]string{{"10~review", "success", "success"}})
		code, out := runGateWith(t, head, fix, "REVIEW_RESULT="+r)
		if code != 3 || !strings.Contains(out, "no earlier approval of "+head+" is reused") {
			t.Errorf("review job %s on an approved head: exit %d, want the gate's fail:\n%s", r, code, out)
		}
	}
}

// carryChain is the review list of a two-hop carry: head carried from mid,
// mid carried from root, root approved by a real review.
func carryChain(root, mid, head string) string {
	review := func(n int, h, from string) string {
		body := ""
		if from != "" {
			body = "<!-- codex-review:verdict head=" + h + " patch=" + strings.Repeat("d", 40) + " carried=" + from + " -->\nCarried"
		}
		return fmt.Sprintf(`{"id":%d,"user":{"login":"codex"},"commit_id":%q,"state":"APPROVED","submitted_at":"2026-11-16T0%d:00:00Z","body":%q}`, n, h, n, body)
	}
	return "[" + review(1, root, "") + "," + review(2, mid, root) + "," + review(3, head, mid) + "]"
}

// A go-luks2 local fix pending upstream (template v5.12.18): the gate takes
// the latest codex attempt across all runs of the PR on the head and its
// carry chain; a failed or canceled re-review is never covered by an older
// approval.
func TestGateRefusesAfterAFailedReviewAttempt(t *testing.T) {
	// v5.14.2: the gate reads every run of the PR on the head through
	// CODEX_ATTEMPT_JQ. A review (either job name; in the folded job the
	// review steps, never the gate steps) that failed or was canceled at or
	// after the standing approval voids it; one before it, or a red gate-only
	// job, does not.
	head := strings.Repeat("a", 40)
	approved := `[{"id":1,"user":{"login":"codex"},"commit_id":"` + head + `","state":"APPROVED","submitted_at":"2026-11-16T01:00:00Z"}]`
	const (
		folded = "Code Review (codex)"
		guard  = "Check the container, the request, the head and any standing verdict"
		gate   = "Require a Codex approval of the head, or a no-review change"
		review = "Review the head with codex"
	)
	step := func(name string, n int, conclusion, at string) string {
		return fmt.Sprintf(`{"name":%q,"number":%d,"status":"completed","conclusion":%q,"started_at":%q}`, name, n, conclusion, at)
	}
	foldedJob := func(conclusion, at string) string {
		return fmt.Sprintf(`{"id":501,"name":%q,"labels":["self-hosted","codex"],"status":"completed","conclusion":%q,"started_at":%q,"steps":[%s,%s,%s]}`,
			folded, conclusion, at, step(guard, 2, "success", at), step(review, 3, conclusion, at), step(gate, 4, "skipped", at))
	}
	hostedGate := fmt.Sprintf(`{"id":502,"name":%q,"labels":["ubuntu-latest"],"status":"completed","conclusion":"failure","started_at":"2026-11-16T02:00:00Z","steps":[%s]}`,
		folded, step(gate, 2, "failure", "2026-11-16T02:00:00Z"))
	for _, c := range []struct {
		name, job string
		pass      bool
	}{
		{"no other run on the head", "", true},
		{"a folded re-review failed after the approval", foldedJob("failure", "2026-11-16T02:00:00Z"), false},
		{"a folded re-review was cancelled after the approval", foldedJob("cancelled", "2026-11-16T02:00:00Z"), false}, //nolint:misspell // the runner's spelling
		{"a red gate-only job in another run", hostedGate, true},
		{"a folded review failed before the approval", foldedJob("failure", "2026-11-16T00:30:00Z"), true},
	} {
		fix := map[string]string{"_pulls_1_reviews": approved}
		if c.job != "" {
			fix["_actions_workflows_7_runs_"+head] = `{"total_count":1,"workflow_runs":[{"id":61,"display_title":"Code Review: PR #1 into main at ` + head + `"}]}`
			fix["_actions_runs_61_jobs"] = `{"total_count":1,"jobs":[` + c.job + `]}`
		}
		code, out := runGateWith(t, head, fix)
		if c.pass && code != 0 {
			t.Errorf("%s: exit %d, want the approval to stand:\n%s", c.name, code, out)
		}
		if !c.pass && (code == 0 || !strings.Contains(out, "run 61") || !strings.Contains(out, "not reused")) {
			t.Errorf("%s: exit %d, want the gate to refuse the voided approval naming run 61:\n%s", c.name, code, out)
		}
	}
}

// A go-luks2 local fix pending upstream (template v5.12.18): the gate's
// ancestry walk stops at a head the reviewer approved directly, as the
// carry step's does (one src for both), so a 20-head carry chain followed by
// a fresh direct approval of its last head carries on to a new head without
// the depth limit; a failed re-review after that approval still fails.
// A go-luks2 local fix pending upstream (template v5.12.18): the gate checks
// the latest attempt on each head of the live carry chain, so a later
// successful review job on one head that posted no direct approval does not
// hide a failed latest attempt on a head it was carried from.
// A go-luks2 local fix pending upstream (template v5.12.18): the same-patch
// carry never carries from a head whose latest codex attempt, or that of any
// head in its carry chain, failed or was canceled.
// runLineage runs the carry step's check_lineage on src, the head a carry is
// about to carry an approval from, over the fixtures in fix, with the
// workflow's CARRY_MAX_HEADS. It returns the output and the exit error.
// A go-luks2 local fix pending upstream (template v5.12.18): the carry step's
// check_lineage and the gate's jq_chain count a carry chain with one depth,
// CARRY_MAX_HEADS heads from the head whose approval stands. A chain the
// carry accepts at the limit passes the gate on the head it approved; one
// head more is refused by both.
// TestCarriedIsReadOnlyFromTheVerdictMarker pins that check_lineage and the
// gate read carried= only from the verdict marker that leads a review body.
// A fresh direct approval whose summary or findings quote carried=<sha> (the
// head itself, or a failed ancestor, even as a whole quoted marker line)
// stays a fresh approval; a real carried marker still parses, and text quoted
// after it adds no ancestor.
// fakeCurl answers the gate's curl from $FIX: the API path, query cut and
// each / made _, then _<sha> for a head_sha query, names the fixture; a
// missing one answers 404. A page past the first of a paged list, and a
// list of the queued or in-progress runs, is empty.
const fakeCurl = `#!/usr/bin/env bash
out= url=
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w|-H|--proto|--max-time|--retry) shift 2 ;;
    http*) url=$1; shift ;;
    *) shift ;;
  esac
done
p=${url#"$REPO_API"}
[ -z "${CALLS:-}" ] || printf '%s\n' "$p" >> "$CALLS"
case "$p" in *[?\&]page=[2-9]*|*[?\&]page=[1-9][0-9]*) echo '[]' > "$out"; printf 200; exit 0 ;; esac
case "$p" in *[?\&]status=*)
  st=${p#*status=}; st=${st%%&*}
  if [ -f "$FIX/twins_$st" ]; then cp "$FIX/twins_$st" "$out"; printf 200
  elif [ -f "$FIX/twins_unreadable" ]; then echo '{}' > "$out"; printf 500
  else echo '{"total_count":0,"workflow_runs":[]}' > "$out"; printf 200; fi
  exit 0 ;;
esac
f="$FIX/$(printf '%s' "${p%%\?*}" | tr / _)"
case "$p" in *head_sha=*) h=${p#*head_sha=}; f=${f}_${h%%&*} ;; esac
case "$p" in *filter=all*) ;; *) [ ! -f "${f}_latest" ] || f=${f}_latest ;; esac
if [ -f "$f" ]; then cp "$f" "$out"; printf 200; else echo '{}' > "$out"; printf 404; fi
`

// runGate runs the gate step's script against fixtures (API path, with /
// made _, to body) for a code change on PR 1, a row PR, at head into main.
func runGate(t *testing.T, head string, fix map[string]string) (int, string) {
	t.Helper()
	return runGateWith(t, head, fix)
}

// runGateWith is runGate with extra NAME=value environment entries, which
// override the defaults (the last entry of a name wins).
func runGateWith(t *testing.T, head string, fix map[string]string, extra ...string) (int, string) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
	g := gateStep(t)
	i := strings.Index(g, "run: |\n")
	if i < 0 {
		t.Fatalf("gate: no run script")
	}
	var script strings.Builder
	for _, l := range strings.Split(g[i+len("run: |\n"):], "\n") {
		script.WriteString(strings.TrimPrefix(l, "          ") + "\n")
	}
	nonCode, row, fixBranch := workflowEnv(t, "NON_CODE_PATHS"), workflowEnv(t, "ROW_BRANCH"), workflowEnv(t, "FIX_BRANCH")
	authors, trusted := workflowEnv(t, "TRUSTED_AUTHORS"), workflowEnv(t, "TRUSTED_PR")
	dir := t.TempDir()
	bin, fixDir, work := filepath.Join(dir, "bin"), filepath.Join(dir, "fix"), filepath.Join(dir, "work")
	for _, d := range []string{bin, fixDir, work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fakeCurl), 0o700); err != nil { //nolint:gosec // a test stub on PATH
		t.Fatal(err)
	}
	// The gate never sleeps (v5.12.6): a sleep it calls fails the run loudly.
	if err := os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/bin/sh\necho \"gate called sleep $*\" >&2\nexit 97\n"), 0o700); err != nil { //nolint:gosec // a test stub on PATH
		t.Fatal(err)
	}
	base := strings.Repeat("b", 40)
	all := map[string]string{
		"_actions_runs_42":                `{"workflow_id":7}`,
		"_compare_" + base + "..." + head: `{"files":[{"filename":"main.go"}]}`,
		"_pulls_1":                        livePR(head, "go-luks2-agent[bot]", "o/r"),
		// v5.14.2: both gates read every run of the PR on the head
		// (`runs?head_sha=`); none but this one by default.
		"_actions_workflows_7_runs_" + head: `{"total_count":0,"workflow_runs":[]}`,
	}
	for k, v := range fix {
		all[k] = v
	}
	for k, v := range all {
		if err := os.WriteFile(filepath.Join(fixDir, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "gate.sh")
	if err := os.WriteFile(path, []byte(script.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", path)
	cmd.Dir = work
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FIX="+fixDir, "GITHUB_RUN_ID=42", "GH_API_TOKEN=x", "FORGE=github", "REVIEWER=codex",
		"REPO_API=https://api.example/repos/o/r", "PR_NUM=1", "EVENT_SHA="+head,
		"BASE_SHA="+base, "BASE_REF=main", "REVIEW_RESULT=skipped", "SCOPE_RESULT=success",
		"NON_CODE_PATHS="+nonCode, "ROW_BRANCH="+row, "FIX_BRANCH="+fixBranch, "HEAD_REF=row/1-gate",
		"TRUSTED_AUTHORS="+authors, "TRUSTED_PR="+trusted, "CODEX_ATTEMPT_JQ="+workflowEnvBlock(t, "CODEX_ATTEMPT_JQ"),
		// v5.14.7: the paths that are never no-code, without which the gate fails.
		"REVIEWED_PATHS="+workflowEnv(t, "REVIEWED_PATHS"), "CONFIG_ONLY_EXCLUDE="+workflowEnv(t, "CONFIG_ONLY_EXCLUDE"))
	cmd.Env = append(cmd.Env, extra...)
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(out)
}

// reviewRuns are fixtures for review runs on PR 1 into main at head: each
// run id to its Codex review job, "skipped" for a job that did not run, or
// a job conclusion (success, failure, ...) with the codex step "success" or
// "skipped". A missing head lists no fixture (HTTP 404).
func reviewRuns(fix map[string]string, head string, runs [][3]string) {
	var list []string
	for _, r := range runs {
		// r[0] is "id" (started at second id, first attempt) or
		// "id@time" (a re-run: second attempt, started at time), or
		// "id+guard" (then a later guard-only re-run that ran no codex).
		// A "~review" or "~re-review" suffix names the run's request kind
		// in its run-name (an ordinary trigger, or an explicit re-review
		// label); without one the run-name is the old one, kind unknown.
		r0, title := r[0], "Code Review: PR #1 into main at "+head
		if k := strings.Index(r0, "~"); k >= 0 {
			kind := r0[k+1:]
			r0 = r0[:k]
			title += map[string]string{"review": " (review: synchronize)", "re-review": " (re-review: labeled effort:high)"}[kind]
		}
		r[0] = r0
		id, started, attempt := r[0], "2026-11-16T00:00:"+r[0]+"Z", 1
		guard := strings.HasSuffix(id, "+guard")
		if guard {
			id = strings.TrimSuffix(id, "+guard")
			started = "2026-11-16T00:00:" + id + "Z"
		}
		if k := strings.Index(r[0], "@"); k >= 0 {
			id, started, attempt = r[0][:k], r[0][k+1:], 2
		}
		list = append(list, fmt.Sprintf(`{"id":%s,"run_started_at":%q,"display_title":%q}`, id, started, title))
		// r[2] "absent": the job lists no review step (stopped before it).
		steps := fmt.Sprintf(`[{"name":"Review the head with codex as uid 1000","conclusion":%q}]`, r[2])
		if r[2] == "absent" {
			steps = `[]`
		}
		// r[1] "scope:<conclusion>": the run's scope job ended so (failure or
		// canceled) and its review job was skipped (needs: scope); else the
		// scope job succeeded.
		scope := "success"
		if c, found := strings.CutPrefix(r[1], "scope:"); found {
			scope, r[1], steps = c, "skipped", `[]`
		}
		job := fmt.Sprintf(`{"id":%s9,"name":"Review scope (InfoSec guard)","run_attempt":%d,"started_at":%q,"status":"completed","conclusion":%q,"steps":[]},`, id, attempt, started, scope)
		job += fmt.Sprintf(`{"id":%s0,"name":"Codex review","run_attempt":%d,"started_at":%q,"status":"completed","conclusion":%q,"steps":%s}`, id, attempt, started, r[1], steps)
		if guard { // the jobs endpoint without filter=all lists only the re-run
			rerun := fmt.Sprintf(`{"id":%s1,"name":"Codex review","run_attempt":2,"started_at":"2026-11-16T09:00:00Z","status":"completed","conclusion":"success","steps":[{"name":"Review the head with codex as uid 1000","conclusion":"skipped"}]}`, id)
			fix["_actions_runs_"+id+"_jobs_latest"] = `{"jobs":[` + rerun + `]}`
			job += "," + rerun
		}
		fix["_actions_runs_"+id+"_jobs"] = `{"jobs":[` + job + `]}`
		if r[1] == "page2" { // a successful page one; a blocking attempt on page two
			fix["_actions_runs_"+id+"_jobs"] = `{"total_count":101,"jobs":[` + strings.Replace(job, `"conclusion":"page2"`, `"conclusion":"success"`, 1) + `]}`
		}
	}
	fix["_actions_workflows_7_runs_"+head] = fmt.Sprintf(`{"total_count":%d,"workflow_runs":[%s]}`, len(list), strings.Join(list, ","))
}

// The gate never waits for a twin review (template v5.12.6). It reads the
// queued and in-progress runs with this run's exact run-name (the same PR,
// base and head) once; since v5.12.12 (ruling 1084) a twin whose "Codex review" job is queued or in progress
// fails the gate at once, naming that run, whose own gate posts the head's
// check. It never sleeps, and an API error still fails closed. Its timeout
// is 10 minutes, since no wait is left to budget for.
func TestGateNeverWaitsForATwinReview(t *testing.T) {
	cr := codeReview(t)
	if !strings.Contains(cr, "# code-review-template: v5.16.0 ") {
		t.Errorf("%s: not template v5.16.0", codeReviewWorkflow)
	}
	gate := regexp.MustCompile(`(?ms)^  gate:\n.*?(?:^  [a-z]|\z)`).FindString(cr)
	if gate == "" {
		t.Fatalf("%s: no gate job", codeReviewWorkflow)
	}
	if !regexp.MustCompile(`(?m)^    timeout-minutes: 10$`).MatchString(gate) {
		t.Errorf("gate: timeout-minutes is not 10")
	}
	g := gateStep(t)
	if strings.Contains(g, "sleep") {
		t.Errorf("gate: the gate sleeps")
	}
	start, end := regexp.MustCompile(`(?m)^ +twin=$`).FindStringIndex(g), strings.Index(g, "verdict=$(")
	if start == nil || end < start[1] {
		t.Fatalf("gate: no twin read before the verdict")
	}
	// The twin read ends where v5.14.2's attempt and lineage readers begin;
	// lineage() walks a carry chain with a bounded loop of its own.
	twinEnd := strings.Index(g[start[0]:], "# v5.14.2 ")
	if twinEnd < 0 || start[0]+twinEnd > end {
		t.Fatalf("gate: no v5.14.2 attempt readers after the twin read")
	}
	for _, gone := range []string{"waited", "4500", "busy="} {
		if strings.Contains(g[start[0]:end], gone) {
			t.Errorf("gate: the twin wait is back (%q)", gone)
		}
	}
	if loop := regexp.MustCompile(`(?m)^ +(?:while|until) `).FindString(g[start[0] : start[0]+twinEnd]); loop != "" {
		t.Errorf("gate: the twin read loops (%q)", loop)
	}
	// The twin selector (v5.12.6): the run-name of this PR, base and head.
	sel := `select(.id != $me and .display_title == $t) | .id`
	if strings.Count(g[start[0]:start[0]+twinEnd], sel) != 1 {
		t.Errorf("gate: the twin read does not match the PR, base and head")
	}
	// v5.12.12 (ruling 1084): a twin reviewing the head fails the gate,
	// approval or not.
	failNow := regexp.MustCompile(`(?m)^ +\[ -z "\$twin" \] \|\|\n +fail "the Codex review of \$EVENT_SHA runs in run \$twin; that run's gate posts this head's check`)
	if !failNow.MatchString(g) {
		t.Errorf("gate: no fail-at-once branch for a head with a twin review")
	}
	if fn, v := failNow.FindStringIndex(g), strings.Index(g, "verdict=$("); fn != nil && fn[0] < v {
		t.Errorf("gate: the twin branch runs before the verdict is read")
	}

	a := strings.Repeat("a", 40)
	title := "Code Review: PR #1 into main at " + a
	approved := `[{"id":1,"user":{"login":"codex"},"commit_id":"` + a + `","state":"APPROVED","submitted_at":"2026-11-16T01:00:00Z","body":""}]`
	changes := `[{"id":1,"user":{"login":"codex"},"commit_id":"` + a + `","state":"REQUEST_CHANGES","submitted_at":"2026-11-16T01:00:00Z","body":""}]`
	runs := func(rs ...string) string {
		return `{"total_count":` + fmt.Sprint(len(rs)) + `,"workflow_runs":[` + strings.Join(rs, ",") + `]}`
	}
	run := func(id, name string) string { return fmt.Sprintf(`{"id":%s,"display_title":%q}`, id, name) }
	jobs := func(status string) string {
		conclusion := "null" // queued or in progress: no conclusion yet
		if status == "completed" {
			conclusion = `"success"`
		}
		return `{"jobs":[{"id":1,"name":"Review scope (InfoSec guard)","status":"completed","conclusion":"success"},` +
			`{"id":2,"name":"Codex review","status":"` + status + `","conclusion":` + conclusion + `}]}`
	}
	type twinCase struct {
		name     string
		reviews  string
		twins    map[string]string // fixture name -> body
		pass     bool
		mentions string
		absent   string
	}
	// try runs the gate on head a. attempts: the review runs per head (nil:
	// one ordinary approving run on a). A twin listed queued or in progress
	// is listed in the unfiltered listing of a's runs too, as GitHub does;
	// "listed_<head>" adds runs to that head's unfiltered listing only.
	try := func(c twinCase, attempts map[string][][3]string) {
		t.Helper()
		if attempts == nil {
			attempts = map[string][][3]string{a: {{"10", "success", "success"}}}
		}
		fix := map[string]string{"_pulls_1_reviews": c.reviews}
		for h, r := range attempts {
			reviewRuns(fix, h, r)
		}
		for k, v := range c.twins {
			switch {
			case k == "twins_queued" || k == "twins_in_progress":
				fix[k] = v
				listRuns(t, fix, a, v)
			case strings.HasPrefix(k, "listed_"):
				listRuns(t, fix, strings.TrimPrefix(k, "listed_"), v)
			default:
				fix[k] = v
			}
		}
		calls := filepath.Join(t.TempDir(), "calls")
		code, out := runGateWith(t, a, fix, "CALLS="+calls)
		if (code == 0) != c.pass || !strings.Contains(out, c.mentions) || strings.Contains(out, c.absent) {
			t.Errorf("%s: exit %d, want pass=%v, %q and not %q in:\n%s", c.name, code, c.pass, c.mentions, c.absent, out)
		}
		if !c.pass && code != 3 {
			t.Errorf("%s: exit %d, want the gate's fail (3)", c.name, code)
		}
		if strings.Contains(out, "gate called sleep") {
			t.Errorf("%s: the gate slept:\n%s", c.name, out)
		}
		log, err := os.ReadFile(calls) //nolint:gosec // the test's own temp file
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, st := range []string{"queued", "in_progress"} {
			if n := strings.Count(string(log), "&status="+st+"&"); n > 1 {
				t.Errorf("%s: the gate listed the %s runs %d times, want one read", c.name, st, n)
			}
		}
	}
	for _, c := range []twinCase{
		{"no twin, approved", approved, nil, true, "codex approved " + a, "runs in run"},
		{"no twin, not approved", "[]", nil, false, "no codex approval of " + a, "runs in run"},
		{"no twin, changes requested", changes, nil, false, "codex requested changes on " + a, "runs in run"},
		{"a queued twin of an ordinary push, not approved", "[]", map[string]string{
			"twins_queued": runs(run("50", title)), "_actions_runs_50_jobs": jobs("queued"),
		}, false, "the Codex review of " + a + " runs in run 50; that run's gate posts this head's check (verdict here: NONE", "no codex approval"},
		{"an in-progress twin of an explicit re-review, changes requested", changes, map[string]string{
			"twins_in_progress": runs(run("51", title)), "_actions_runs_51_jobs": jobs("in_progress"),
		}, false, "runs in run 51; that run's gate posts this head's check (verdict here: REQUEST_CHANGES", "requested changes on"},
		// v5.12.12 (ruling 1084): approval or not, a twin reviewing the
		// head fails the gate; the twin's gate posts the check.
		{"a twin reviews, the head is already approved", approved, map[string]string{
			"twins_in_progress": runs(run("53", title)), "_actions_runs_53_jobs": jobs("in_progress"),
		}, false, "runs in run 53; that run's gate posts this head's check (verdict here: APPROVED", "codex approved"},
		{"the first twin is named", "[]", map[string]string{
			"twins_queued":          runs(run("54", title)),
			"twins_in_progress":     runs(run("55", title)),
			"_actions_runs_54_jobs": jobs("queued"), "_actions_runs_55_jobs": jobs("in_progress"),
		}, false, "runs in run 54;", "run 55"},
		{"a twin whose review has ended is no twin", "[]", map[string]string{
			"twins_in_progress": runs(run("56", title)), "_actions_runs_56_jobs": jobs("completed"),
		}, false, "no codex approval of " + a, "runs in run"},
		{"this run itself is no twin", "[]", map[string]string{
			"twins_in_progress": runs(run("42", title)), "_actions_runs_42_jobs": jobs("in_progress"),
		}, false, "no codex approval of " + a, "runs in run"},
		{"a run into another base is no twin", "[]", map[string]string{
			"twins_queued": runs(run("57", "Code Review: PR #1 into dev at "+a)), "_actions_runs_57_jobs": jobs("queued"),
		}, false, "no codex approval of " + a, "runs in run"},
		{"a run of another PR is no twin", "[]", map[string]string{
			"twins_queued": runs(run("58", "Code Review: PR #10 into main at "+a)), "_actions_runs_58_jobs": jobs("queued"),
		}, false, "no codex approval of " + a, "runs in run"},
		{"a run-name with another suffix is no twin", "[]", map[string]string{
			"twins_queued": runs(run("59", title+" (other: x)")), "_actions_runs_59_jobs": jobs("queued"),
		}, false, "no codex approval of " + a, "runs in run"},
		{"the twin listing cannot be read", approved, map[string]string{"twins_unreadable": ""},
			false, "cannot list the queued runs on " + a, "codex approved"},
		{"a twin's jobs cannot be read", approved, map[string]string{
			"twins_queued": runs(run("60", title)),
		}, false, "cannot read the jobs of run 60", "codex approved"},
	} {
		try(c, nil)
	}
}

// listRuns adds the runs of the listing body to the unfiltered listing of
// head's runs, as GitHub lists a queued or in-progress run under every
// status. The gate's own run (42) is left out: its review ended before its
// gate started.
func listRuns(t *testing.T, fix map[string]string, head, body string) {
	t.Helper()
	type listing struct {
		TotalCount   int               `json:"total_count"`
		WorkflowRuns []json.RawMessage `json:"workflow_runs"`
	}
	var all, add listing
	key := "_actions_workflows_7_runs_" + head
	if s, found := fix[key]; found {
		if err := json.Unmarshal([]byte(s), &all); err != nil {
			t.Fatalf("listing of %s: %v", head, err)
		}
	}
	if err := json.Unmarshal([]byte(body), &add); err != nil {
		t.Fatalf("listing %q: %v", body, err)
	}
	for _, r := range add.WorkflowRuns {
		var run struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(r, &run); err != nil {
			t.Fatalf("run %s: %v", r, err)
		}
		if run.ID != 42 {
			all.WorkflowRuns = append(all.WorkflowRuns, r)
		}
	}
	all.TotalCount = len(all.WorkflowRuns)
	out, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	fix[key] = string(out)
}

// v5.12.18: the run-name (display_title) names the PR, its base and its
// head, and nothing else; the guard refuses a run not so named, and every
// twin reader matches it exactly.
// The re-arm step runs only after the confirm step, pins the mutation to the
// approved head (expectedHeadOid: GitHub's live schema, introspection
// 2026-11-17, lists it on EnablePullRequestAutoMergeInput) and reports armed
// only when GitHub's answer carries no error.
// rearmCurl stands in for curl in the re-arm step: it records each call as
// "METHOD URL" in $STUB_DIR/calls and answers from the fixture files. A
// GraphQL call is answered by its query: v5.14.1's merge-queue read from
// queue.json, its enqueue from enqueue.json, the auto-merge arm from arm.json.
const rearmCurl = `#!/usr/bin/env bash
out= method=GET url= data=
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -X) method=$2; shift 2 ;;
    --data-binary) data=${2#@}; shift 2 ;;
    -w|-H|--proto|--max-time) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
echo "$method $url" >> "$STUB_DIR/calls"
case "$method $url" in
  "GET "*/pulls/*) f=pr.json ;;
  "POST "*/graphql)
    f=arm.json
    if [ -n "$data" ] && [ -f "$data" ]; then
      case "$(cat "$data")" in
        *mergeQueue*) f=queue.json ;;
        *enqueuePullRequest*) f=enqueue.json ;;
      esac
    fi ;;
  "PUT "*/merge) f=merge.json ;;
  *) f=none ;;
esac
if [ -f "$STUB_DIR/$f" ]; then cp "$STUB_DIR/$f" "$out"; printf 200; else echo '{}' > "$out"; printf 404; fi
`

// runRearm runs the re-arm step's script against an open PR on the approved
// head whose live labels are labels (a JSON array), and returns its exit status,
// output and the API calls it made.
func runRearm(t *testing.T, labels string) (int, string, []string) {
	t.Helper()
	return runRearmOn(t, labels, "main")
}

// runRearmOn runs the re-arm step on a PR whose live base is base; the run
// was reviewed against main.
func runRearmOn(t *testing.T, labels, base string) (int, string, []string) {
	t.Helper()
	return runRearmQueue(t, labels, base, rearmNoQueue)
}

// rearmNoQueue is GitHub's answer for a base branch without a merge queue.
const rearmNoQueue = `{"data":{"repository":{"mergeQueue":null}}}`

// runRearmQueue is runRearmOn with queue as the answer to v5.14.1's
// merge-queue read (GraphQL repository.mergeQueue(branch:)).
func runRearmQueue(t *testing.T, labels, base, queue string) (int, string, []string) {
	t.Helper()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	script := runScript(t, stepBlock(t, codeReview(t), "Re-arm auto-merge on the approved head"))
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{work, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const head = "1111111111111111111111111111111111111111"
	files := map[string]string{
		filepath.Join(bin, "curl"):         rearmCurl,
		filepath.Join(work, "lib.sh"):      "load_token() { :; }\nHDR=\"$WORK/hdr\"\n",
		filepath.Join(work, "hdr"):         "Authorization: token x\n",
		filepath.Join(dir, "pr.json"):      fmt.Sprintf(`{"state":"open","draft":false,"auto_merge":null,"node_id":"PR_1","head":{"sha":%q},"base":{"ref":%q,"repo":{"full_name":"o/r"}},"labels":%s}`, head, base, labels),
		filepath.Join(dir, "arm.json"):     `{"errors":[{"message":"Pull request is in clean status"}]}`,
		filepath.Join(dir, "queue.json"):   queue,
		filepath.Join(dir, "enqueue.json"): `{"data":{"enqueuePullRequest":{"mergeQueueEntry":{"position":1}}}}`,
		filepath.Join(dir, "merge.json"):   `{"sha":"2222222222222222222222222222222222222222","merged":true}`,
		filepath.Join(dir, "step.sh"):      script,
	}
	for p, body := range files {
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", filepath.Join(dir, "step.sh"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_DIR="+dir, "WORK="+work, "PR_NUM=7", "EVENT_SHA="+head, "BASE_REF=main",
		"REPO_API=https://api.example/repos/o/r", "FORGE_API=https://api.example")
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("re-arm step did not run: %v", err)
		}
		code = ee.ExitCode()
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return code, string(out), strings.Fields(strings.ReplaceAll(string(calls), " ", "_"))
}

// A go-luks2 local fix pending upstream (template v5.12.18): a PR retargeted
// after its review is neither armed nor merged.
// TestRearmNeverArmsAHeldPullRequest: a PR carrying the hold label
// needs-owner is neither armed nor merged, and the step ends green (v5.12.16;
// since v5.14.4 needs-owner is the only hold); with no hold, and with
// do-not-finish or needs-coordinator, which hold nothing since v5.14.4, it
// goes on (here GitHub reads it clean, so it squash-merges at the approved
// head). A retargeted PR is refused by the gate
// (TestGateRefusesARetargetedPullRequest).
func TestRearmNeverArmsAHeldPullRequest(t *testing.T) {
	code, out, calls := runRearm(t, `[{"name":"code-review"},{"name":"needs-owner"}]`)
	for _, c := range calls {
		if !strings.HasPrefix(c, "GET_") {
			t.Errorf("needs-owner: the step made a write call %s\n%s", c, out)
		}
	}
	if code != 0 || !strings.Contains(out, "auto-merge is not armed") {
		t.Errorf("needs-owner: want a green step that leaves the PR unarmed, got exit %d:\n%s", code, out)
	}

	want := []string{
		"GET_https://api.example/repos/o/r/pulls/7",
		"POST_https://api.example/graphql",
		"POST_https://api.example/graphql", // v5.14.1: the base branch's merge queue, none here
		"PUT_https://api.example/repos/o/r/pulls/7/merge",
	}
	for _, labels := range []string{
		`[{"name":"code-review"}]`,
		`[{"name":"code-review"},{"name":"do-not-finish"}]`,
		`[{"name":"code-review"},{"name":"needs-coordinator"}]`,
	} {
		code, out, calls := runRearm(t, labels)
		if code != 0 || strings.Join(calls, " ") != strings.Join(want, " ") || !strings.Contains(out, "squash-merged") {
			t.Errorf("labels %s: want exit 0, calls %v and a squash merge; got exit %d, calls %v:\n%s", labels, want, code, calls, out)
		}
	}
}

// TestRearmJoinsTheMergeQueue: code-review template v5.14.1. On GitHub's
// clean-status refusal, a base branch with a merge queue gets the PR added to
// the queue pinned to the approved head, never a direct merge; an unreadable
// queue answer is a warning, never read as "no queue".
func TestRearmJoinsTheMergeQueue(t *testing.T) {
	code, out, calls := runRearmQueue(t, `[{"name":"code-review"}]`, "main", `{"data":{"repository":{"mergeQueue":{"id":"MQ_1"}}}}`)
	want := []string{
		"GET_https://api.example/repos/o/r/pulls/7",
		"POST_https://api.example/graphql",
		"POST_https://api.example/graphql",
		"POST_https://api.example/graphql",
	}
	if code != 0 || strings.Join(calls, " ") != strings.Join(want, " ") || !strings.Contains(out, "added to the main merge queue") {
		t.Errorf("merge queue: want exit 0, calls %v and the PR queued; got exit %d, calls %v:\n%s", want, code, calls, out)
	}

	for _, answer := range []string{`{"errors":[{"message":"boom"}]}`, `{"data":{}}`, `not json`} {
		code, out, calls = runRearmQueue(t, `[{"name":"code-review"}]`, "main", answer)
		for _, c := range calls {
			if strings.HasPrefix(c, "PUT_") {
				t.Errorf("queue answer %s: the step merged directly (%s)\n%s", answer, c, out)
			}
		}
		if code != 0 || !strings.Contains(out, "::warning::") {
			t.Errorf("queue answer %s: want a green step with a warning, got exit %d:\n%s", answer, code, out)
		}
	}
}

// TestFreshOwnerResumeResetsAnExhaustedCount: a fresh owner-resume restarts
// an exhausted count (v5.12.1) at the five-round limit (v5.14.5), with
// needs-coordinator still on from before v5.14.4, which since v5.14.5 neither
// raises the limit nor is taken off; the posting step takes owner-resume off
// later.
func TestFreshOwnerResumeResetsAnExhaustedCount(t *testing.T) {
	cr := codeReview(t)
	i := strings.Index(cr, "          # v5.10.7: THE OWNER RESUMES.")
	j := strings.Index(cr, `          if [ "$done_rounds" -ge "$limit" ] && [ "$latest" != APPROVED ] && [ "$head_moved" = 1 ]; then`)
	if i < 0 || j < i {
		t.Fatalf("%s: no owner-resume block before the round limit", codeReviewWorkflow)
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
	for _, c := range []struct {
		name, labels, resumeID, want string
	}{
		{"fresh owner-resume with needs-coordinator on", `["code-review","needs-coordinator","owner-resume"]`, "77", "rounds=0 limit=5 relabel="},
		{"no owner-resume with needs-coordinator on", `["code-review","needs-coordinator"]`, "", "rounds=5 limit=5 relabel="},
	} {
		script := "set -euo pipefail\nshopt -s inherit_errexit\ndie() { echo \"die: $*\" >&2; exit 1; }\n" +
			"rel=''; relabel() { rel=\"$rel$1 $2\"; }\napi_all() { die \"unexpected api_all $*\"; }\n" +
			"FORGE=github PR_NUM=1 hist='[]' latest=CHANGES_REQUESTED done_rounds=5 last_round=5 limit=5 GITHUB_OUTPUT=/dev/null\n" +
			"labels='" + c.labels + "' resume_id='" + c.resumeID + "'\n" +
			cr[i:j] + "echo \"rounds=$done_rounds limit=$limit relabel=$rel\"\n"
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if lines := strings.Split(strings.TrimSpace(string(out)), "\n"); err != nil || lines[len(lines)-1] != c.want {
			t.Errorf("%s: got %q (%v), want last line %q", c.name, out, err, c.want)
		}
	}
}

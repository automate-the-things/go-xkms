package buildgates

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// #3854: handoff-package-list.yml publishes the version list of the private
// package go-xkms-ci-handoff. A reader deletes images by it, so a
// listing that cannot be read to its end is not published, and the job holds
// packages: read alone.

const (
	handoffListWorkflow = "../../.github/workflows/handoff-package-list.yml"
	handoffListPackage  = "go-xkms-ci-handoff"
	handoffListArtifact = "go-xkms-ci-handoff-versions"
)

type handoffListStep struct {
	Name            string            `yaml:"name"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	Run             string            `yaml:"run"`
	Env             map[string]string `yaml:"env"`
	With            map[string]string `yaml:"with"`
	ContinueOnError any               `yaml:"continue-on-error"`
}

type handoffListWF struct {
	On          map[string]yaml.Node `yaml:"on"`
	Permissions map[string]string    `yaml:"permissions"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress *bool  `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		If              string            `yaml:"if"`
		ContinueOnError any               `yaml:"continue-on-error"`
		Permissions     map[string]string `yaml:"permissions"`
		TimeoutMinutes  int               `yaml:"timeout-minutes"`
		RunsOn          string            `yaml:"runs-on"`
		Steps           []handoffListStep `yaml:"steps"`
	} `yaml:"jobs"`
}

func readHandoffList(t *testing.T) (handoffListWF, string) {
	t.Helper()
	body, err := os.ReadFile(handoffListWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	var wf handoffListWF
	if err := yaml.Unmarshal(body, &wf); err != nil {
		t.Fatal(err)
	}
	if len(wf.Jobs) != 1 || len(wf.Jobs["list"].Steps) != 2 {
		t.Fatalf("want the one job list with a listing and an upload step, got %+v", wf.Jobs)
	}
	return wf, string(body)
}

// handoffListSecret matches a use of the secrets context: dotted, indexed or
// whole (toJSON(secrets)).
var handoffListSecret = regexp.MustCompile(`\bsecrets\b(\.\w+)?`)

// handoffUploadPin matches the upload action at a full commit.
var handoffUploadPin = regexp.MustCompile(`^actions/upload-artifact@[0-9a-f]{40}$`)

func TestHandoffPackageListWorkflow(t *testing.T) {
	wf, body := readHandoffList(t)

	if got := slices.Sorted(maps.Keys(wf.On)); !slices.Equal(got, []string{"schedule", "workflow_dispatch"}) {
		t.Errorf("triggers = %v, want schedule and workflow_dispatch alone", got)
	}
	var schedule []struct {
		Cron string `yaml:"cron"`
	}
	node := wf.On["schedule"]
	if err := node.Decode(&schedule); err != nil {
		t.Fatal(err)
	}
	if len(schedule) != 1 {
		t.Fatalf("schedule = %+v, want one entry", schedule)
	}
	// One plain number in the minute field fires at most once an hour.
	fields := strings.Fields(schedule[0].Cron)
	if len(fields) != 5 {
		t.Fatalf("cron %q has not five fields", schedule[0].Cron)
	}
	if minute, err := strconv.Atoi(fields[0]); err != nil || minute < 1 || minute > 59 {
		t.Errorf("cron %q: the minute must be one number from 1 to 59", schedule[0].Cron)
	}

	if wf.Permissions == nil || len(wf.Permissions) != 0 {
		t.Errorf("workflow permissions = %v, want {}", wf.Permissions)
	}
	job := wf.Jobs["list"]
	if !maps.Equal(job.Permissions, map[string]string{"packages": "read"}) {
		t.Errorf("job permissions = %v, want packages: read alone", job.Permissions)
	}
	if wf.Concurrency.Group != "handoff-package-list" || wf.Concurrency.CancelInProgress == nil || *wf.Concurrency.CancelInProgress {
		t.Errorf("concurrency = %+v, want the one fixed group, never cancelled", wf.Concurrency)
	}
	if want := "${{ github.ref == 'refs/heads/main' && github.server_url == 'https://github.com' }}"; job.If != want {
		t.Errorf("job if = %q, want %q", job.If, want)
	}
	if job.ContinueOnError != nil {
		t.Errorf("job continue-on-error = %v: a failed listing must end the run", job.ContinueOnError)
	}
	if job.TimeoutMinutes != 10 {
		t.Errorf("timeout-minutes = %d, want 10", job.TimeoutMinutes)
	}
	if job.RunsOn != "ubuntu-latest" {
		t.Errorf("runs-on = %q, want the hosted runner", job.RunsOn)
	}
	for _, m := range handoffListSecret.FindAllString(body, -1) {
		if m != "secrets.GITHUB_TOKEN" {
			t.Errorf("the workflow uses %s: only the job's own token is allowed", m)
		}
	}
	for _, s := range job.Steps {
		if s.If != "" || s.ContinueOnError != nil {
			t.Errorf("step %q has if or continue-on-error: a failed listing must end the run", s.Name)
		}
	}
	upload := job.Steps[1]
	if !handoffUploadPin.MatchString(upload.Uses) {
		t.Errorf("the last step uses %q, want actions/upload-artifact at a full commit", upload.Uses)
	}
	want := map[string]string{
		"name": handoffListArtifact, "path": handoffListArtifact + ".json",
		"retention-days": "3", "if-no-files-found": "error",
	}
	if !maps.Equal(upload.With, want) {
		t.Errorf("upload with = %v, want %v", upload.With, want)
	}
	env := map[string]string{
		"GH_TOKEN": "${{ github.token }}", "API_URL": "${{ github.api_url }}",
		"OWNER": "${{ github.repository_owner }}", "PACKAGE": handoffListPackage, "OUTPUT": want["path"],
	}
	if got := job.Steps[0].Env; !maps.Equal(got, env) {
		t.Errorf("listing env = %v, want %v", got, env)
	}
}

// fakeHandoffCurl answers page N from $FAKE/N.json with the status on the
// next unread line of $FAKE/N.status (200 without one; the last line
// repeats; 000 is a call that timed out). A page with no file is an empty list.
// $FAKE/N.link is the page's Link header. Each call is logged.
const fakeHandoffCurl = `#!/usr/bin/env bash
set -euo pipefail
out="" limit="" headers=""
while [ $# -gt 0 ]; do
  case $1 in
    -o) out=$2; shift ;;
    -D) headers=$2; shift ;;
    --max-time) limit=$2; shift ;;
    -H) [ "$2" != @- ] || cat > "$FAKE/header"; shift ;;
    -w|--connect-timeout) shift ;;
    -sS) ;;
    http*) url=$1 ;;
    *) echo "fake curl: unexpected argument $1" >&2; exit 2 ;;
  esac
  shift
done
echo "$limit $url" >> "$FAKE/calls"
page=${url##*page=}
status=200
if [ -s "$FAKE/$page.status" ]; then
  mapfile -t lines < "$FAKE/$page.status"
  status=${lines[0]}
  [ "${#lines[@]}" -eq 1 ] || printf '%s\n' "${lines[@]:1}" > "$FAKE/$page.status"
fi
if [ "$status" = 000 ]; then printf 000; exit 28; fi
{
  printf 'HTTP/2 %s\r\n' "$status"
  [ ! -e "$FAKE/$page.link" ] || printf 'link: %s\r\n' "$(cat "$FAKE/$page.link")"
  printf '\r\n'
} > "$headers"
if [ -e "$FAKE/$page.json" ]; then cat "$FAKE/$page.json" > "$out"; else echo '[]' > "$out"; fi
printf '%s' "$status"
`

func handoffDigest(id int) string { return fmt.Sprintf("sha256:%064x", id) }

// handoffVersion is one version as the packages API answers it.
func handoffVersion(id int, created string, tags ...string) string {
	quoted := []string{}
	for _, tag := range tags {
		quoted = append(quoted, strconv.Quote(tag))
	}
	return fmt.Sprintf(`{"id":%d,"name":%q,"created_at":%q,"updated_at":%q,"metadata":{"package_type":"container","container":{"tags":[%s]}}}`,
		id, handoffDigest(id), created, created, strings.Join(quoted, ","))
}

// handoffLink is a Link header value with these relations.
func handoffLink(rels ...string) string {
	links := []string{}
	for _, rel := range rels {
		links = append(links, fmt.Sprintf(`<https://api.invalid/versions?per_page=100&page=9>; rel=%q`, rel))
	}
	return strings.Join(links, ", ")
}

func handoffPage(versions ...string) string { return "[" + strings.Join(versions, ",") + "]" }

// runHandoffList runs the listing step's own text with a fake curl and sleep
// first on PATH. It returns the step's log, the calls made, the output file
// (nil when there is none) and the step's error.
func runHandoffList(t *testing.T, files map[string]string) (log string, calls []string, output []byte, runErr error) {
	t.Helper()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("the listing step needs %s: %v", tool, err)
		}
	}
	wf, _ := readHandoffList(t)
	step := wf.Jobs["list"].Steps[0]
	bin, fake, work := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(path, body string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "curl"), fakeHandoffCurl, 0o700)
	write(filepath.Join(bin, "sleep"), "#!/bin/sh\nexit 0\n", 0o700)
	for name, body := range files {
		write(filepath.Join(fake, name), body, 0o600)
	}
	// A list left by something else must not survive a failed run.
	out := filepath.Join(work, step.Env["OUTPUT"])
	write(out, "stale", 0o600)

	cmd := exec.Command("bash", "-e", "-c", step.Run) // #nosec G204 -- the repository's own workflow step
	cmd.Dir = work
	cmd.Env = []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE=" + fake, "TMPDIR=" + t.TempDir(),
		"GH_TOKEN=job-token", "API_URL=https://api.invalid", "OWNER=example-org",
		"PACKAGE=" + step.Env["PACKAGE"], "OUTPUT=" + step.Env["OUTPUT"],
	}
	logged, runErr := cmd.CombinedOutput()
	if body, err := os.ReadFile(filepath.Join(fake, "calls")); err == nil { // #nosec G304 -- the test's own directory
		calls = strings.Split(strings.TrimSpace(string(body)), "\n")
	}
	header, err := os.ReadFile(filepath.Join(fake, "header")) // #nosec G304 -- the test's own directory
	if err != nil || string(header) != "Authorization: Bearer job-token\n" {
		t.Errorf("authorization header = %q, %v", header, err)
	}
	output, err = os.ReadFile(out) // #nosec G304 -- the test's own directory
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(logged), calls, output, runErr
}

func TestHandoffPackageListListsEveryPage(t *testing.T) {
	const day1, day2, day3 = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", "2026-12-03T00:00:00Z"
	log, calls, output, err := runHandoffList(t, map[string]string{
		"1.json": handoffPage(handoffVersion(30, day3, "run-1-1-1"), handoffVersion(12, day2, "old")),
		// 12 moved to this page while the list was read, with a new tag.
		"2.json":   handoffPage(handoffVersion(12, day2, "a", "b"), handoffVersion(11, day2), handoffVersion(40, day1)),
		"1.status": "502\n503\n200\n",
		"2.status": "000\n429\n200\n",
		"1.link":   handoffLink("next", "last"),
		"2.link":   handoffLink("prev", "first"),
	})
	if err != nil {
		t.Fatalf("the listing failed: %v\n%s", err, log)
	}
	const url = "30 https://api.invalid/orgs/example-org/packages/container/" + handoffListPackage + "/versions?per_page=100&page="
	if want := []string{url + "1", url + "1", url + "1", url + "2", url + "2", url + "2", url + "3"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
	if want := "4 versions on 2 pages"; !strings.Contains(log, want) {
		t.Errorf("log %q does not say %q", log, want)
	}
	type version struct {
		ID        int      `json:"id"`
		Digest    string   `json:"digest"`
		Tags      []string `json:"tags"`
		CreatedAt string   `json:"created_at"`
		UpdatedAt string   `json:"updated_at"`
	}
	var list struct {
		Package  string    `json:"package"`
		ListedAt string    `json:"listed_at"`
		Count    int       `json:"count"`
		Versions []version `json:"versions"`
	}
	dec := json.NewDecoder(strings.NewReader(string(output)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		t.Fatalf("output %q: %v", output, err)
	}
	if at, err := time.Parse(time.RFC3339, list.ListedAt); err != nil || !strings.HasSuffix(list.ListedAt, "Z") || time.Since(at) > time.Hour {
		t.Errorf("listed_at = %q, want the present time in UTC", list.ListedAt)
	}
	want := []version{
		{40, handoffDigest(40), []string{}, day1, day1},
		{11, handoffDigest(11), []string{}, day2, day2},
		{12, handoffDigest(12), []string{"a", "b"}, day2, day2},
		{30, handoffDigest(30), []string{"run-1-1-1"}, day3, day3},
	}
	equal := func(a, b version) bool {
		return a.ID == b.ID && a.Digest == b.Digest && slices.Equal(a.Tags, b.Tags) && a.CreatedAt == b.CreatedAt && a.UpdatedAt == b.UpdatedAt
	}
	if list.Package != handoffListPackage || list.Count != len(want) || !slices.EqualFunc(list.Versions, want, equal) {
		t.Errorf("list = %+v, want %+v", list, want)
	}
}

func TestHandoffPackageListFailsClosed(t *testing.T) {
	good := handoffPage(handoffVersion(1, "2026-12-01T00:00:00Z", "a"))
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
		calls int
	}{
		{"a refused call", map[string]string{"1.status": "403\n", "1.json": `{"message":"no"}`}, "page 1 was refused with HTTP 403", 1},
		{"a second page that keeps failing", map[string]string{"1.json": good, "2.status": "502\n"}, "page 2 failed 3 times, the last time with HTTP 502", 4},
		{"a second page that stays rate limited", map[string]string{"1.json": good, "2.status": "429\n"}, "page 2 failed 3 times, the last time with HTTP 429", 4},
		{"a refused second page", map[string]string{"1.json": good, "2.status": "404\n"}, "page 2 was refused with HTTP 404", 2},
		{"a call that times out", map[string]string{"1.json": good, "2.status": "000\n"}, "page 2 failed 3 times, the last time with no complete answer", 4},
		{"an announced page that is empty", map[string]string{"1.json": good, "1.link": handoffLink("next", "last")}, "page 2 is empty, but a next page was announced", 2},
		{"an announced page after a previous one", map[string]string{"1.json": good, "1.link": handoffLink("prev", "next")}, "page 2 is empty, but a next page was announced", 2},
		{"an empty page that announces another", map[string]string{"1.json": good, "2.link": handoffLink("next")}, "page 2 is empty, but a next page was announced", 2},
		{"an object instead of a list", map[string]string{"1.json": `{"versions":[]}`}, "page 1 is not a JSON list", 1},
		{"an answer that is not JSON", map[string]string{"1.json": "<html>"}, "page 1 is not a JSON list", 1},
		{"an answer without a body", map[string]string{"1.json": ""}, "page 1 is not a JSON list", 1},
		{"an empty list", map[string]string{"1.json": "[]"}, "the first page is empty", 1},
		{"a version without a digest", map[string]string{"1.json": good, "2.json": strings.ReplaceAll(good, handoffDigest(1), "latest")}, "page 2 has a version without a sha256: digest", 2},
		{"a version without tags", map[string]string{"1.json": strings.ReplaceAll(good, `"tags"`, `"labels"`)}, "page 1 has a version without", 1},
		{"an element that is no object", map[string]string{"1.json": `["x"]`}, "page 1 has a version without", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			log, calls, output, err := runHandoffList(t, c.files)
			if err == nil {
				t.Errorf("the listing passed:\n%s", log)
			}
			if !strings.Contains(log, c.want) {
				t.Errorf("log %q does not say %q", log, c.want)
			}
			if len(calls) != c.calls {
				t.Errorf("calls = %q, want %d", calls, c.calls)
			}
			if output != nil {
				t.Errorf("a failed listing left an output file: %q", output)
			}
		})
	}
}

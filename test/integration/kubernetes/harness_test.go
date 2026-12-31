//go:build integration && kubernetes

package kubernetes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"k8s.io/kms/pkg/util"
)

// TestVersions_PinnedAndSupported holds versions.go to its contract: every
// image is pinned by digest, no minor is below LowestMinor, and each minor
// appears once.
func TestVersions_PinnedAndSupported(t *testing.T) {
	if len(SupportedMinors) == 0 {
		t.Fatal("SupportedMinors is empty")
	}
	seen := map[string]bool{}
	for _, m := range SupportedMinors {
		if seen[m.Name] {
			t.Errorf("minor %s listed twice", m.Name)
		}
		seen[m.Name] = true
		if minorLess(m.Name, LowestMinor) {
			t.Errorf("minor %s is below the lowest supported minor %s", m.Name, LowestMinor)
		}
		for _, img := range []string{m.APIServerImage, m.EtcdImage} {
			if !pinnedByDigest(img) {
				t.Errorf("minor %s: image %q is not pinned by a sha256 digest", m.Name, img)
			}
		}
		if !strings.Contains(m.APIServerImage, ":v"+m.Name+".") {
			t.Errorf("minor %s: API server image %q is of another minor", m.Name, m.APIServerImage)
		}
	}
}

// TestHarness_APIServerReady starts a stock API server of each supported
// minor against its own etcd, waits until it reports ready, checks that it
// serves the minor asked for and that the harness's client certificate is
// authorized, then stops it and checks that nothing is left running.
func TestHarness_APIServerReady(t *testing.T) {
	for _, m := range SupportedMinors {
		t.Run(m.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()

			h, err := Start(ctx, t, Config{Minor: m})
			if err != nil {
				t.Fatalf("start API server %s: %v", m.Name, err)
			}
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					_ = h.Stop(context.Background())
				}
			})

			if err := h.WaitReady(ctx); err != nil {
				t.Fatalf("API server %s not ready: %v\n%s", m.Name, err, h.Logs(context.Background()))
			}

			v, err := h.Version(ctx)
			if err != nil {
				t.Fatalf("version: %v", err)
			}
			if !strings.HasPrefix(v, "v"+m.Name+".") {
				t.Fatalf("API server reports %s, want minor %s", v, m.Name)
			}

			if err := h.CheckAdmin(ctx); err != nil {
				t.Fatalf("admin client: %v", err)
			}

			stopped = true
			if err := h.Stop(ctx); err != nil {
				t.Fatalf("stop: %v", err)
			}
			if running := h.Running(ctx); len(running) != 0 {
				t.Fatalf("containers still present after Stop: %v", running)
			}
			gone, cancelGone := context.WithTimeout(ctx, 3*time.Second)
			defer cancelGone()
			if err := h.WaitReady(gone); err == nil {
				t.Fatal("API server still answers after Stop")
			}
		})
	}
}

// TestHarness_RunScopedOwnership holds that every container a harness starts
// is named under its run and labelled with it: the CI stale-stack reaper
// removes only names under the CI prefix, so a container named outside the
// run outlives a job that died before its cleanup.
func TestHarness_RunScopedOwnership(t *testing.T) {
	t.Setenv(RunEnv, "go-xkms-ci-7-1-10")
	run, err := runScope()
	if err != nil {
		t.Fatalf("runScope: %v", err)
	}
	if run != "go-xkms-ci-7-1-10" {
		t.Fatalf("runScope = %q, want %s's value", run, RunEnv)
	}
	etcd, api := containerNames(run, "abcd1234")
	for _, name := range []string{etcd, api} {
		if !strings.HasPrefix(name, "go-xkms-ci-") || !strings.HasPrefix(name, run+"-") || !strings.HasSuffix(name, "-abcd1234") {
			t.Errorf("container %q is not named under run %s with id abcd1234", name, run)
		}
	}
	if etcd == api {
		t.Errorf("etcd and API server share the name %q", etcd)
	}
	labels := strings.Join(ownerLabels(run, "abcd1234", "peer0"), " ")
	for _, want := range []string{harnessLabel + "=abcd1234", harnessRunLabel + "=" + run, harnessPeerLabel + "=peer0"} {
		if !strings.Contains(labels, "--label "+want) {
			t.Errorf("owner labels %q lack %s", labels, want)
		}
	}

	t.Setenv(RunEnv, "")
	if run, err := runScope(); err != nil || run != defaultRun {
		t.Errorf("runScope with %s unset = %q, %v; want %s", RunEnv, run, err, defaultRun)
	}
	t.Setenv(RunEnv, "go-xkms-ci-1;rm")
	if _, err := runScope(); err == nil {
		t.Errorf("runScope accepted %s=%q", RunEnv, "go-xkms-ci-1;rm")
	}
}

// fakeReapDocker answers the docker calls of reapOrphans: ps lists
// $FAKE_PS, inspect answers for the peers below, and every call is logged to
// $FAKE_LOG.
const fakeReapDocker = `#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$1" in
ps) printf "$FAKE_PS" ;;
inspect)
  for last; do :; done
  case "$last" in
  peer-gone) echo "Error: No such container: $last" >&2; exit 1 ;;
  peer-live) echo running ;;
  peer-exited) echo exited ;;
  *) echo "Cannot connect to the Docker daemon" >&2; exit 1 ;;
  esac ;;
esac
`

// runReap runs reapOrphans against fakeReapDocker listing ps and returns its
// error and the docker calls it made.
func runReap(t *testing.T, ps string) ([]string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fakeReapDocker), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "log")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_LOG", log)
	t.Setenv("FAKE_PS", ps)
	err := reapOrphans(context.Background())
	data, _ := os.ReadFile(log)
	return strings.Split(strings.TrimSpace(string(data)), "\n"), err
}

// TestReapOrphans: the stale-stack reaper never removes a running
// container, so a harness whose test process died is removed once its peer,
// the container the test ran in, is gone or stopped; a harness whose peer
// runs, or whose peer docker cannot account for, is left alone.
func TestReapOrphans(t *testing.T) {
	calls, err := runReap(t, `c1 peer-gone\nc2 peer-live\nc3 peer-gone\nc4 peer-exited\n`)
	if err != nil {
		t.Fatalf("reapOrphans: %v", err)
	}
	if !strings.Contains(calls[0], "--filter label="+harnessPeerLabel) {
		t.Errorf("ps call %q does not select by %s", calls[0], harnessPeerLabel)
	}
	var rms []string
	for _, c := range calls {
		if strings.HasPrefix(c, "rm ") {
			rms = append(rms, c)
		}
	}
	want := []string{"rm -f -v c1 c3", "rm -f -v c4"}
	if strings.Join(rms, "|") != strings.Join(want, "|") {
		t.Errorf("removed %q, want %q", rms, want)
	}

	calls, err = runReap(t, `c1 peer-unknown\nc2 peer-gone\n`)
	if err == nil {
		t.Errorf("reapOrphans succeeded when docker could not inspect a peer")
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "rm ") {
			t.Errorf("reapOrphans removed %q although a peer could not be inspected", c)
		}
	}
}

// TestHarness_RunLabelIsTheMakefiles holds that the run label the harness
// puts on its containers is the one the Makefile's cleanup (clean-test-containers
// and integration-test-kubernetes) removes them by: a container labelled
// otherwise outlives a timed-out or cancelled run.
func TestHarness_RunLabelIsTheMakefiles(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "\nKUBERNETES_HARNESS_RUN_LABEL := " + harnessRunLabel + "\n"; !strings.Contains(string(b), want) {
		t.Errorf("Makefile does not set KUBERNETES_HARNESS_RUN_LABEL to the harness's run label %s", harnessRunLabel)
	}
}

// TestFreePorts_ParallelHarnessesNeverShare holds that two harnesses started
// in parallel are never handed the same loopback port, even when the kernel
// reports one port free twice: the containers bind it only after the probe
// listener closes, so the second harness's etcd or API server would fail to
// listen, or the first's client would reach the second's server.
func TestFreePorts_ParallelHarnessesNeverShare(t *testing.T) {
	probes := []int{41001, 41002, 41003, 41001, 41002, 41003, 41004, 41005, 41006}
	orig := probePort
	t.Cleanup(func() { probePort = orig })
	next := 0
	probePort = func() (int, error) {
		p := probes[next%len(probes)]
		next++
		return p, nil
	}

	first, err := freePorts(3)
	if err != nil {
		t.Fatalf("first harness: %v", err)
	}
	t.Cleanup(func() { releasePorts(first) })
	second, err := freePorts(3)
	if err != nil {
		t.Fatalf("second harness: %v", err)
	}
	t.Cleanup(func() { releasePorts(second) })

	seen := map[int]bool{}
	for _, p := range append(append([]int{}, first...), second...) {
		if seen[p] {
			t.Fatalf("port %d handed to two live harnesses: %v and %v", p, first, second)
		}
		seen[p] = true
	}

	// Released ports are handed out again.
	releasePorts(first)
	next = 0
	third, err := freePorts(3)
	if err != nil {
		t.Fatalf("third harness after the first released: %v", err)
	}
	releasePorts(third)
	if third[0] != first[0] {
		t.Errorf("third harness got %v, want the released %v", third, first)
	}
}

// TestProbePort_OutsideEphemeralRange holds that a probed port lies below the
// kernel's ephemeral range: between the probe and the containers' bind, the
// kernel hands ephemeral ports to other sockets of the namespace (a plugin
// connection, an image pull), so a port inside the range could be taken.
func TestProbePort_OutsideEphemeralRange(t *testing.T) {
	lo, err := ephemeralLow()
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		p, err := probePort()
		if err != nil {
			t.Fatal(err)
		}
		if p < lowestPort || p >= lo {
			t.Fatalf("probePort returned %d, want a port in [%d, %d), below the ephemeral range", p, lowestPort, lo)
		}
	}
}

// TestEncryptionConfig_AnySocketPath holds that a socket path of any
// characters reaches the API server unchanged: the configuration is read back
// as YAML and each endpoint through the parser the API server uses.
func TestEncryptionConfig_AnySocketPath(t *testing.T) {
	sockets := []string{
		"/run/xkms/kms.sock",
		"/run/with space/kms.sock",
		"/run/a: b #c/kms.sock",
		"/run/\"quoted\" 'twice'/kms.sock",
		"/run/100%41/kms.sock",
		"/run/what?x=1&y/kms.sock",
		"/run/line\nbreak\ttab/kms.sock",
		"/run/back\\slash,comma/kms.sock",
		"/run/schl\u00fcssel/kms.sock",
		"/run/not-utf8-\xff/kms.sock",
	}
	b, err := encryptionConfig(sockets)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Resources  []struct {
			Resources []string                       `yaml:"resources"`
			Providers []map[string]map[string]string `yaml:"providers"`
		} `yaml:"resources"`
	}
	if err := yaml.Unmarshal(b, &got); err != nil {
		t.Fatalf("the configuration is no YAML: %v\n%s", err, b)
	}
	if got.APIVersion != "apiserver.config.k8s.io/v1" || got.Kind != "EncryptionConfiguration" {
		t.Errorf("configuration is %s %s", got.APIVersion, got.Kind)
	}
	if len(got.Resources) != 1 || !slices.Equal(got.Resources[0].Resources, []string{"secrets"}) {
		t.Fatalf("configuration covers %+v, want secrets only", got.Resources)
	}
	providers := got.Resources[0].Providers
	if len(providers) != len(sockets) {
		t.Fatalf("%d providers for %d sockets", len(providers), len(sockets))
	}
	for i, want := range sockets {
		kms, ok := providers[i]["kms"]
		if !ok || len(providers[i]) != 1 {
			t.Errorf("provider %d is %v, want kms only", i, providers[i])
			continue
		}
		if name := fmt.Sprintf("xkms-%d", i+1); kms["name"] != name || kms["apiVersion"] != "v2" || kms["timeout"] != "10s" {
			t.Errorf("provider %d is %v, want %s, v2, 10s", i, kms, name)
		}
		path, err := util.ParseEndpoint(kms["endpoint"])
		if err != nil {
			t.Errorf("socket %q: endpoint %q: %v", want, kms["endpoint"], err)
			continue
		}
		if path != want {
			t.Errorf("socket %q reads back as %q", want, path)
		}
	}
}

// TestWritePKI_NoServiceAccountKeyWithASigner holds that an API server whose
// tokens an external signer signs gets no signing key it could use instead.
func TestWritePKI_NoServiceAccountKeyWithASigner(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		want []string
	}{
		{"signer", Config{TokenSignerSocket: "/run/signer.sock"}, []string{"client-ca.crt", "server.crt", "server.key"}},
		{"no signer", Config{}, []string{"client-ca.crt", "sa.key", "server.crt", "server.key"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, _, err := writePKI(dir, c.cfg); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range entries {
				got = append(got, e.Name())
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("writePKI wrote %v, want %v", got, c.want)
			}
			named := strings.Contains(strings.Join(apiServerFlags(c.cfg, 1, 2), " "), "sa.key")
			if written := slices.Contains(got, "sa.key"); named != written {
				t.Errorf("the API server's flags name sa.key: %v, written: %v", named, written)
			}
		})
	}
}

// TestHarness_MountsOnlyTheSocketDirectories holds that the API server sees
// the directory of each of its sockets and no other mount of the container
// the test runs in, such as the docker socket.
func TestHarness_MountsOnlyTheSocketDirectories(t *testing.T) {
	t.Run("choice", testMountChoice)
	t.Run("refusals", testMountRefusals)
	t.Run("container", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		// No plugin serves the socket: the mounts are fixed when the
		// container is created, whether or not the API server gets ready.
		dir := socketDir(ctx, t)
		h, err := Start(ctx, t, Config{Minor: SupportedMinors[0], KMSSockets: []string{filepath.Join(dir, "kms.sock")}})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		out, err := docker(ctx, "inspect", "--type", "container", "--format", "{{json .Mounts}}", h.api)
		if err != nil {
			t.Fatal(err)
		}
		var mounts []containerMount
		if err := json.Unmarshal([]byte(out), &mounts); err != nil {
			t.Fatalf("mounts %q: %v", out, err)
		}
		if len(mounts) != 1 || mounts[0].Destination != dir {
			t.Errorf("the API server's mounts are %+v, want %s only", mounts, dir)
		}
	})
}

// testMountChoice checks the mounts among the arguments that create the API
// server's container, in a container and on a host.
func testMountChoice(t *testing.T) {
	ws := socketDirs(t, "kms", "signer", "a,b")
	cfg := Config{
		KMSSockets:        []string{ws + "/kms/a.sock", ws + "/kms/b.sock", ws + "/a,b/kms.sock"},
		TokenSignerSocket: ws + "/signer/signer.sock",
	}
	mounts := []containerMount{
		{Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"},
		{Source: "/volumes/ws/_data", Destination: ws},
		{Source: "/volumes/signer/_data", Destination: ws + "/signer"},
		{Source: "/volumes/sibling/_data", Destination: ws + "/km"},
	}
	for _, c := range []struct {
		name string
		peer string
		want []string
	}{
		{"in a container", "peer0", []string{
			"type=bind,source=/volumes/ws/_data/kms,target=" + ws + "/kms",
			`type=bind,"source=/volumes/ws/_data/a,b","target=` + ws + `/a,b"`,
			"type=bind,source=/volumes/signer/_data,target=" + ws + "/signer",
		}},
		{"on a host", "", []string{
			"type=bind,source=" + ws + "/kms,target=" + ws + "/kms",
			`type=bind,"source=` + ws + `/a,b","target=` + ws + `/a,b"`,
			"type=bind,source=" + ws + "/signer,target=" + ws + "/signer",
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sockets, err := mountArgs(cfg, c.peer != "", mounts)
			if err != nil {
				t.Fatal(err)
			}
			h := &Harness{cfg: cfg, id: "abcd1234", api: "api0", peer: c.peer}
			args := h.apiCreateArgs("run0", sockets)
			var got []string
			for i, a := range args {
				if a == "--mount" {
					got = append(got, args[i+1])
				}
				if a == "-v" || strings.HasPrefix(a, "--volume") {
					t.Errorf("argument %s gives the API server a mount besides its sockets", a)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("mounts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}

	t.Run("no socket", func(t *testing.T) {
		if args, err := mountArgs(Config{}, true, mounts); err != nil || len(args) != 0 {
			t.Errorf("mountArgs without a socket = %q, %v; want none", args, err)
		}
	})
}

// testMountRefusals checks that a socket directory the docker host has no
// path of is an error that names it.
func testMountRefusals(t *testing.T) {
	ws := socketDirs(t, "kms")
	dir := ws + "/kms"
	for _, c := range []struct {
		name   string
		dir    string
		mounts []containerMount
	}{
		{"no mount", dir, nil},
		{"a mount beside it", dir, []containerMount{{Source: "/host", Destination: ws + "/km"}, {Source: "/host", Destination: dir + "/below"}}},
		{"a tmpfs inside a mount", dir, []containerMount{{Destination: dir}, {Source: "/host", Destination: ws}}},
		{"a missing directory", ws + "/missing", []containerMount{{Source: "/host", Destination: ws}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			args, err := mountArgs(Config{KMSSockets: []string{c.dir + "/kms.sock"}}, true, c.mounts)
			if err == nil {
				t.Fatalf("mountArgs = %q, want an error", args)
			}
			if !strings.Contains(err.Error(), c.dir) {
				t.Errorf("error %q does not name %s", err, c.dir)
			}
		})
	}
}

// socketDirs makes the directories names in a new directory and returns that
// one, with no symbolic link in its path.
func socketDirs(t *testing.T, names ...string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.Mkdir(filepath.Join(root, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestHarness_EtcdNeedsAClientCertificate holds that etcd, which every
// process of the shared network namespace can reach, answers only a client
// with a certificate of etcd's own CA.
func TestHarness_EtcdNeedsAClientCertificate(t *testing.T) {
	t.Run("arguments", testEtcdArguments)
	t.Run("certificates", testEtcdCertificates)
	for _, m := range SupportedMinors {
		t.Run("container "+m.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			h, err := Start(ctx, t, Config{Minor: m})
			if err != nil {
				t.Fatalf("start: %v", err)
			}
			admin := h.client.Transport.(*http.Transport).TLSClientConfig.Certificates
			for name, port := range map[string]int{"client": h.ports.etcdClient, "peer": h.ports.etcdPeer} {
				url := fmt.Sprintf("https://127.0.0.1:%d/version", port)
				// etcd is up once it answers its own client, so a refusal
				// below is not a listener that is still missing.
				for {
					err := tlsGet(ctx, url, h.etcdTLS)
					if err == nil {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatalf("etcd's %s port does not answer its own client: %v\n%s", name, err, h.Logs(context.Background()))
					case <-time.After(500 * time.Millisecond):
					}
				}
				for who, certs := range map[string][]tls.Certificate{"no certificate": nil, "a certificate of another CA": admin} {
					cfg := h.etcdTLS.Clone()
					cfg.Certificates = certs
					if err := tlsGet(ctx, url, cfg); err == nil {
						t.Errorf("etcd's %s port answered a client with %s", name, who)
					}
				}
			}
		})
	}
}

// tlsGet sends one GET over a connection of its own and returns nil when the
// server answers it, whatever the status.
func tlsGet(ctx context.Context, url string, cfg *tls.Config) error {
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// testEtcdArguments checks that both listeners of etcd ask for a client
// certificate, and that the API server and the container's etcdctl have one.
func testEtcdArguments(t *testing.T) {
	h := &Harness{id: "abcd1234", etcd: "etcd0", ports: harnessPorts{api: 1, etcdClient: 2, etcdPeer: 3}}
	etcd := h.etcdCreateArgs("run0")
	api := apiServerFlags(h.cfg, h.ports.api, h.ports.etcdClient)
	for _, c := range []struct {
		what string
		args []string
		want []string
	}{
		{"etcd", etcd, []string{
			"--listen-client-urls=https://127.0.0.1:2",
			"--advertise-client-urls=https://127.0.0.1:2",
			"--client-cert-auth=true",
			"--trusted-ca-file=" + configDir + "/ca.crt",
			"--listen-peer-urls=https://127.0.0.1:3",
			"--peer-client-cert-auth=true",
			"--peer-trusted-ca-file=" + configDir + "/ca.crt",
			"ETCDCTL_CACERT=" + configDir + "/ca.crt",
			"ETCDCTL_CERT=" + configDir + "/client.crt",
			"ETCDCTL_KEY=" + configDir + "/client.key",
		}},
		{"API server", api, []string{
			"--etcd-servers=https://127.0.0.1:2",
			"--etcd-cafile=" + configDir + "/etcd-ca.crt",
			"--etcd-certfile=" + configDir + "/etcd-client.crt",
			"--etcd-keyfile=" + configDir + "/etcd-client.key",
		}},
	} {
		for _, want := range c.want {
			if !slices.Contains(c.args, want) {
				t.Errorf("%s lacks the argument %s", c.what, want)
			}
		}
		for _, a := range c.args {
			if strings.Contains(a, "http://") {
				t.Errorf("%s has the argument %s without TLS", c.what, a)
			}
		}
	}
}

// testEtcdCertificates checks that etcd's CA vouches for the API server's
// client certificate and not for the harness's admin certificate, and that
// neither container gets the key of the other.
func testEtcdCertificates(t *testing.T) {
	work := socketDirs(t, "etcd", "api")
	admin, _, err := writePKI(work+"/api", Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := writeEtcdPKI(work+"/etcd", work+"/api")
	if err != nil {
		t.Fatal(err)
	}
	client, err := tls.LoadX509KeyPair(work+"/api/etcd-client.crt", work+"/api/etcd-client.key")
	if err != nil {
		t.Fatal(err)
	}
	server, err := tls.LoadX509KeyPair(work+"/etcd/server.crt", work+"/etcd/server.key")
	if err != nil {
		t.Fatal(err)
	}
	verify := func(c tls.Certificate, host string, usage x509.ExtKeyUsage) error {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Verify(x509.VerifyOptions{Roots: cfg.RootCAs, DNSName: host, KeyUsages: []x509.ExtKeyUsage{usage}})
		return err
	}
	if err := verify(client, "", x509.ExtKeyUsageClientAuth); err != nil {
		t.Errorf("etcd refuses the API server's certificate: %v", err)
	}
	if err := verify(server, "127.0.0.1", x509.ExtKeyUsageServerAuth); err != nil {
		t.Errorf("the API server refuses etcd's certificate: %v", err)
	}
	if err := verify(admin, "", x509.ExtKeyUsageClientAuth); err == nil {
		t.Error("etcd accepts the harness's admin certificate, which is not of its CA")
	}

	serverKey, err := os.ReadFile(work + "/etcd/server.key")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(work + "/api")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(work, "api", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), string(serverKey)) {
			t.Errorf("the API server's %s holds etcd's serving key", e.Name())
		}
	}
}

// fakeStopDocker logs every call to $FAKE_LOG and fails the one whose last
// argument is $FAKE_FAIL.
const fakeStopDocker = `#!/bin/sh
echo "$*" >> "$FAKE_LOG"
for last; do :; done
if [ "$last" = "$FAKE_FAIL" ]; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
`

// TestStop_RetriesAfterAFailure holds that Stop reports a container it could
// not remove, that the next call removes that one alone, and that a call with
// nothing left does nothing.
func TestStop_RetriesAfterAFailure(t *testing.T) {
	for _, fail := range []string{"api0", "etcd0"} {
		t.Run(fail, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fakeStopDocker), 0o755); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(dir, "log")
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("FAKE_LOG", log)
			t.Setenv("FAKE_FAIL", fail)
			h := &Harness{api: "api0", etcd: "etcd0", left: []string{"api0", "etcd0"}}
			if err := h.Stop(context.Background()); err == nil {
				t.Fatalf("Stop reported no error although %s was not removed", fail)
			}
			t.Setenv("FAKE_FAIL", "")
			for range 2 {
				if err := h.Stop(context.Background()); err != nil {
					t.Fatalf("Stop after the failure: %v", err)
				}
			}
			b, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Split(strings.TrimSpace(string(b)), "\n")
			want := []string{"rm --force --volumes api0", "rm --force --volumes etcd0", "rm --force --volumes " + fail}
			if !slices.Equal(got, want) {
				t.Errorf("docker calls %q, want %q", got, want)
			}
		})
	}
}

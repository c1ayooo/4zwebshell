package webshell

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestValidateRejectsMalformedOps(t *testing.T) {
	cases := []Op{
		{Kind: "shell"},
		{Kind: OpExec},
		{Kind: OpExec, Command: "   "},
		{Kind: OpFiles},
		{Kind: OpFiles, File: "touch", Path: "/tmp"},
		{Kind: OpFiles, File: FileRename, Path: "/tmp/a"},
		{Kind: OpFiles, File: FileChmod, Path: "/tmp/a"},
		{Kind: OpFiles, File: FileRead, Path: "/tmp/a", Length: -1},
		{Kind: OpFiles, File: FileRead, Path: "/tmp/a", Offset: -1},
		{Kind: OpFiles, File: FileWrite, Path: "/tmp/a", Offset: -1},
		{Kind: OpFiles, File: FileWrite, Path: "/tmp/a", Data: make([]byte, ShellFileChunkSize+1)},
	}
	for i, op := range cases {
		if err := Validate(op); err == nil {
			t.Fatalf("case %d: malformed op accepted: %+v", i, op)
		}
	}
	valid := []Op{
		{Kind: OpPing}, {Kind: OpInfo}, {Kind: OpRemove},
		{Kind: OpExec, Command: "id"},
		{Kind: OpFiles, File: FileList, Path: "/tmp"},
		{Kind: OpFiles, File: FileRead, Path: "/tmp/a", Offset: 10, Length: 4096},
		{Kind: OpFiles, File: FileWrite, Path: "/tmp/a", Data: []byte("x")},
		{Kind: OpFiles, File: FileDelete, Path: "/tmp/a", Recursive: true},
		{Kind: OpFiles, File: FileRename, Path: "/tmp/a", Target: "/tmp/b"},
		{Kind: OpFiles, File: FileMkdir, Path: "/tmp/new"},
		{Kind: OpFiles, File: FileChmod, Path: "/tmp/a", Mode: "0644"},
	}
	for _, op := range valid {
		if err := Validate(op); err != nil {
			t.Fatalf("valid %s op rejected: %v", op.Kind, err)
		}
	}
}

// A credential or op no operation could use is refused before any request
// leaves the executor: reaching the handler fails the test.
func TestRunValidatesBeforeAnyRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request: %s %s", r.Method, r.URL)
	}))
	defer srv.Close()
	key, err := GenerateShellKey()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		cred Credential
		op   Op
	}{
		{Credential{Type: "php", Protocol: ShellProtocolV2, Carrier: "X-abcdef0123"}, Op{Kind: OpPing}},
		{Credential{Type: "php", Protocol: ShellProtocolV2, Key: key}, Op{Kind: OpPing}},
		{Credential{Type: "python", Protocol: ShellProtocolV2, Key: key, Carrier: "X-abcdef0123"}, Op{Kind: OpPing}},
		{Credential{Type: "jsp", Protocol: ShellProtocolLegacy}, Op{Kind: OpExec, Command: "id"}},
		{Credential{Type: "jsp", Protocol: ShellProtocolLegacy, Password: "p"}, Op{Kind: OpExec}},
		{Credential{Type: "jsp", Protocol: ShellProtocolLegacy, Password: "p"}, Op{Kind: OpInfo}},
		{Credential{Type: "jsp", Protocol: ShellProtocolLegacy, Password: "p"}, Op{Kind: OpRemove}},
	}
	for i, c := range cases {
		if _, err := Run(context.Background(), NewDeepClient(5*time.Second), srv.URL, c.cred, c.op); err == nil {
			t.Fatalf("case %d: unusable credential/op accepted", i)
		}
	}
}

func TestRunExecLegacySendsPasswordAndCommand(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		_, _ = w.Write([]byte("uid=33(www-data)\n"))
	}))
	defer srv.Close()

	cred := Credential{Type: "jsp", Protocol: ShellProtocolLegacy, Password: "s3cret"}
	res, err := Run(context.Background(), NewDeepClient(5*time.Second), srv.URL+"/s.jsp", cred, Op{Kind: OpExec, Command: "id"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Output != "uid=33(www-data)\n" {
		t.Fatalf("output = %q", res.Output)
	}
	if got.Get("pwd") != "s3cret" || got.Get("cmd") != "id" {
		t.Fatalf("legacy request = %v", got)
	}
}

func TestRunPingLegacyReportsAliveAndDead(t *testing.T) {
	// The liveness probe runs "echo <marker>"; a real shell echoes it back.
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_, _ = w.Write([]byte(strings.TrimPrefix(r.PostForm.Get("cmd"), "echo ")))
	}))
	defer echo.Close()
	static := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>a normal page</html>"))
	}))
	defer static.Close()

	cred := Credential{Type: "jsp", Protocol: ShellProtocolLegacy, Password: "s3cret"}
	client := NewDeepClient(5 * time.Second)
	alive, err := Run(context.Background(), client, echo.URL, cred, Op{Kind: OpPing})
	if err != nil || !alive.Alive {
		t.Fatalf("echoing shell = alive:%v %q, %v", alive.Alive, alive.Message, err)
	}
	// The static page pins a false-alive bug: a legacy shell rebuilt from its
	// URL and password has no marker, and an empty marker used to match every
	// body.
	dead, err := Run(context.Background(), client, static.URL, cred, Op{Kind: OpPing})
	if err != nil || dead.Alive {
		t.Fatalf("static page = alive:%v %q, %v", dead.Alive, dead.Message, err)
	}
}

func TestNewV2CredentialMintsDistinctShells(t *testing.T) {
	first, firstPayload, err := NewV2Credential("php")
	if err != nil {
		t.Fatal(err)
	}
	second, secondPayload, err := NewV2Credential("php")
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Key) == string(second.Key) || first.Carrier == second.Carrier || firstPayload.SHA256 == secondPayload.SHA256 {
		t.Fatal("two shells share a key, a carrier or a file hash")
	}
	// The key is baked into the deployed file: that is the only place it lives.
	for _, pair := range []struct {
		cred    Credential
		payload ShellPayload
	}{{first, firstPayload}, {second, secondPayload}} {
		if !strings.Contains(pair.payload.Content, base64.StdEncoding.EncodeToString(pair.cred.Key)) {
			t.Fatal("the deployed file does not carry its own key")
		}
		if !strings.Contains(pair.payload.Content, pair.cred.Carrier) {
			t.Fatal("the deployed file does not carry its carrier")
		}
	}
	if _, _, err := NewV2Credential("python"); err == nil {
		t.Fatal("an unknown shell type built a payload")
	}
}

// The credential crosses a process boundary before an executor sees it; the
// key must survive that trip intact.
func TestCredentialSurvivesTheWire(t *testing.T) {
	cred, _, err := NewV2Credential("php")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	var back Credential
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if string(back.Key) != string(cred.Key) || back.Carrier != cred.Carrier || back.Protocol != ShellProtocolV2 {
		t.Fatalf("credential changed on the wire: %+v", back)
	}
}

// fakeShell answers the v2 protocol in memory. behavior decides per wire op
// what the "deployed shell" does, so a test can make a delete fail or make a
// shell that claims success and keeps answering.
func fakeShell(t *testing.T, cred Credential, behavior func(wire string) (status int, reply string)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get(cred.Carrier)
		if token == "" {
			token = r.PostFormValue(cred.Carrier)
		}
		if token == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		plain, err := openShellToken(cred.Key, ShellCryptoModeForType(cred.Type), token, time.Now())
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		status, reply := behavior(string(plain))
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(reply))
			return
		}
		sealed, err := sealShellToken(cred.Key, ShellCryptoModeForType(cred.Type), []byte(reply), time.Now())
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(sealed))
	}))
}

// A delete request failing is not the verdict: the shell is gone only if an
// independent probe no longer reaches the protocol.
func TestRunRemoveIsDecidedByTheVerifyProbe(t *testing.T) {
	cred, _, err := NewV2Credential("php")
	if err != nil {
		t.Fatal(err)
	}
	client := NewDeepClient(5 * time.Second)

	refusing := fakeShell(t, cred, func(wire string) (int, string) {
		if strings.HasPrefix(wire, "D|") {
			return http.StatusInternalServerError, "unlink failed"
		}
		return http.StatusNotFound, "Not Found"
	})
	defer refusing.Close()
	res, err := Run(context.Background(), client, refusing.URL+"/shell.php", cred, Op{Kind: OpRemove})
	if err != nil || !res.Removed {
		t.Fatalf("a failed delete followed by 404s = removed:%v %q, %v", res.Removed, res.Message, err)
	}

	lying := fakeShell(t, cred, func(wire string) (int, string) {
		if strings.HasPrefix(wire, "D|") {
			return http.StatusOK, shellResponsePlain([]byte(ShellSelfDeleteOK))
		}
		return http.StatusOK, shellResponsePlain(nil)
	})
	defer lying.Close()
	res, err = Run(context.Background(), client, lying.URL+"/shell.php", cred, Op{Kind: OpRemove})
	if err != nil || res.Removed {
		t.Fatalf("a shell that keeps answering = removed:%v %q, %v", res.Removed, res.Message, err)
	}
}

// TestRunAgainstADeployedPHPRuntime drives the whole basic set through Run
// against a real `php -S` process, the way both executors do.
func TestRunAgainstADeployedPHPRuntime(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php CLI not installed")
	}
	if testing.Short() {
		t.Skip("skipping runtime shell test in -short mode")
	}
	cred, payload, err := NewV2Credential("php")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	shellPath := filepath.Join(dir, "shell.php")
	if err := os.WriteFile(shellPath, []byte(payload.Content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := fmt.Sprintf("http://%s/shell.php", startPHPServer(t, php, dir))
	ctx, client := context.Background(), NewDeepClient(10*time.Second)
	run := func(op Op) Result {
		t.Helper()
		res, err := Run(ctx, client, target, cred, op)
		if err != nil {
			t.Fatalf("%s %s: %v", op.Kind, op.File, err)
		}
		return res
	}

	if res := run(Op{Kind: OpPing}); !res.Alive {
		t.Fatalf("ping = %q", res.Message)
	}
	if res := run(Op{Kind: OpInfo}); res.Info == nil || res.Info.OS == "" {
		t.Fatalf("info = %+v", res.Info)
	}
	if res := run(Op{Kind: OpExec, Command: "echo run-ok"}); !strings.Contains(res.Output, "run-ok") {
		t.Fatalf("exec = %q", res.Output)
	}

	listed := run(Op{Kind: OpFiles, File: FileList, Path: dir})
	if listed.Files == nil {
		t.Fatal("list returned nothing")
	}
	found := false
	for _, entry := range listed.Files.Entries {
		found = found || entry.Name == "hello.txt"
	}
	if !found {
		t.Fatalf("list is missing hello.txt: %+v", listed.Files.Entries)
	}
	if res := run(Op{Kind: OpFiles, File: FileRead, Path: filepath.Join(dir, "hello.txt")}); string(res.Chunk.Data) != "hello" {
		t.Fatalf("read = %q", res.Chunk.Data)
	}
	written := filepath.Join(dir, "new.txt")
	run(Op{Kind: OpFiles, File: FileWrite, Path: written, Start: true, Data: []byte{0x00, 0xfe, 'J', 'W'}})
	if res := run(Op{Kind: OpFiles, File: FileRead, Path: written}); string(res.Chunk.Data) != "\x00\xfeJW" {
		t.Fatalf("read back = %x", res.Chunk.Data)
	}

	if res := run(Op{Kind: OpRemove}); !res.Removed {
		t.Fatalf("remove = %q", res.Message)
	}
	if _, err := os.Stat(shellPath); !os.IsNotExist(err) {
		t.Fatalf("the shell file is still on disk: %v", err)
	}
}

func TestTruncateOutputCutsOnARuneBoundary(t *testing.T) {
	if got := TruncateOutput("uid=33(www-data)\n", MaxOutput); got != "uid=33(www-data)\n" {
		t.Fatalf("short output changed: %q", got)
	}
	exact := strings.Repeat("a", MaxOutput)
	if got := TruncateOutput(exact, MaxOutput); got != exact {
		t.Fatal("output at the cap was cut")
	}
	// 3000 three-byte characters: the cap falls two bytes into a character.
	got := TruncateOutput(strings.Repeat("中", 3000), 8192)
	if !utf8.ValidString(got) {
		t.Fatal("the cut split a character")
	}
	body := strings.TrimSuffix(got, "…(截断)")
	if n := len([]rune(body)); n != (8192-len("…(截断)"))/3 {
		t.Fatalf("kept %d characters, want %d", n, (8192-len("…(截断)"))/3)
	}
}

// A cut result must still fit the cap it was cut to: a ledger row that refuses
// an over-long value would silently drop the output it was given.
func TestTruncateOutputStaysWithinTheCap(t *testing.T) {
	for _, max := range []int{1, 4, 9, 10, 100, MaxOutput} {
		got := TruncateOutput(strings.Repeat("ab", max+50), max)
		if !utf8.ValidString(got) || len(got) > max {
			t.Fatalf("max %d: cut output is %d bytes", max, len(got))
		}
	}
	if got := TruncateOutput(strings.Repeat("中", 5000), 100); len(got) > 100 || !utf8.ValidString(got) {
		t.Fatalf("multibyte cut = %d bytes", len(got))
	}
}

// An operation's output is bounded where it is produced: a shell that prints
// megabytes must not turn into a megabyte result.
func TestRunExecBoundsTheOutputItReturns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 3*MaxOutput)))
	}))
	defer srv.Close()

	cred := Credential{Type: "jsp", Protocol: ShellProtocolLegacy, Password: "s3cret"}
	res, err := Run(context.Background(), NewDeepClient(5*time.Second), srv.URL, cred, Op{Kind: OpExec, Command: "cat big"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) > MaxOutput || !strings.HasSuffix(res.Output, "…(截断)") {
		t.Fatalf("output was not bounded: %d bytes", len(res.Output))
	}
}

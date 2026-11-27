package tools

// The tools trust two external pieces: the control plane's participant API and
// the target shell. These tests stand both up for real (httptest) and drive the
// tools through the tool environment a turn carries.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/chainreactors/cyber/core/operation"
	coretool "github.com/chainreactors/cyber/core/tool"
)

// fakeControlPlane is the participant API: one ledger row, its credential, a
// registration echo and the outcome receipts.
type fakeControlPlane struct {
	mu         sync.Mutex
	rows       []map[string]any
	credential map[string]any
	registered []map[string]any
	outcomes   []map[string]any
	auth       string
	srv        *httptest.Server
}

func newFakeControlPlane(t *testing.T) *fakeControlPlane {
	t.Helper()
	fp := &fakeControlPlane{
		auth: "Bearer run-token",
		rows: []map[string]any{{
			"id": "sh_1", "name": "shell.jsp", "url": "", "type": "jsp", "protocol": "legacy",
			"source": "operator", "status": "alive", "node_id": "node-1",
		}},
		credential: map[string]any{"type": "jsp", "protocol": "legacy", "password": "s3cret"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != fp.auth {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		fp.mu.Lock()
		defer fp.mu.Unlock()
		switch {
		case r.URL.Path == "/shells" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"shells": fp.rows})
		case r.URL.Path == "/shells" && r.Method == http.MethodPost:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"bad body"}`, http.StatusBadRequest)
				return
			}
			fp.registered = append(fp.registered, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"shell":   map[string]any{"id": "sh_new", "protocol": "v2", "status": "unknown"},
				"payload": map[string]any{"filename": "shell.php", "content": "<?php /* minted */", "sha256": strings.Repeat("a", 64)},
			})
		case strings.HasSuffix(r.URL.Path, "/credential"):
			_ = json.NewEncoder(w).Encode(fp.credential)
		case strings.HasSuffix(r.URL.Path, "/outcome"):
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"bad body"}`, http.StatusBadRequest)
				return
			}
			fp.outcomes = append(fp.outcomes, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sh_1"})
		default:
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		}
	})
	fp.srv = httptest.NewServer(mux)
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakeControlPlane) receipts() []map[string]any {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]map[string]any(nil), fp.outcomes...)
}

// turnContext is the environment a turn carries: the participant API base and
// the run's ready-to-use Authorization line.
func turnContext(fp *fakeControlPlane) context.Context {
	return operation.ContextWithToolEnv(context.Background(), []string{
		"ZRCIN_AGENT=" + fp.srv.URL,
		"ZRCIN_AUTH=Authorization: " + fp.auth,
	})
}

// fakeLegacyShell is a deployed JSP one-liner: it checks the password, runs
// the command field and echoes the output.
type fakeLegacyShell struct {
	srv *httptest.Server
	got url.Values
	mu  sync.Mutex
}

func newFakeLegacyShell(t *testing.T) *fakeLegacyShell {
	t.Helper()
	f := &fakeLegacyShell{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.got = r.PostForm
		f.mu.Unlock()
		if r.PostForm.Get("pwd") != "s3cret" {
			_, _ = w.Write([]byte("usage"))
			return
		}
		_, _ = w.Write([]byte("uid=0(root)\n"))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func toolSet(t *testing.T, nodeID string) map[string]coretool.Tool {
	t.Helper()
	tools, err := New(Config{NodeID: nodeID}).Tools()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]coretool.Tool{}
	for _, tool := range tools {
		out[tool.Name()] = tool
	}
	return out
}

func execute(t *testing.T, tool coretool.Tool, ctx context.Context, args string) (string, error) {
	t.Helper()
	res, err := tool.Execute(ctx, args)
	if err != nil {
		return "", err
	}
	return coretool.ResultText(res), nil
}

// A turn without the session identity makes every tool unavailable instead of
// guessing a platform address.
func TestToolsNeedTheTurnIdentity(t *testing.T) {
	tools := toolSet(t, "node-1")
	ctx := context.Background()
	for name, args := range map[string]string{
		"webshell_list":   `{}`,
		"webshell_exec":   `{"id":"sh_1","command":"id"}`,
		"webshell_info":   `{"id":"sh_1"}`,
		"webshell_remove": `{"id":"sh_1"}`,
	} {
		if _, err := execute(t, tools[name], ctx, args); err == nil || !strings.Contains(err.Error(), "no session identity") {
			t.Fatalf("%s without identity = %v", name, err)
		}
	}
}

func TestListReadsTheProjectLedger(t *testing.T) {
	cp := newFakeControlPlane(t)
	text, err := execute(t, toolSet(t, "node-1")["webshell_list"], turnContext(cp), `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `"sh_1"`) || !strings.Contains(text, "legacy") {
		t.Fatalf("list = %s", text)
	}
}

// The model's operation runs here, against the target, with the credential the
// platform handed out; what it observed goes back as a receipt.
func TestExecRunsTheShellAndRecordsTheOutcome(t *testing.T) {
	cp := newFakeControlPlane(t)
	shell := newFakeLegacyShell(t)
	cp.rows[0]["url"] = shell.srv.URL + "/s.jsp"

	text, err := execute(t, toolSet(t, "node-1")["webshell_exec"], turnContext(cp), `{"id":"sh_1","command":"id"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `"output":"uid=0(root)\n"`) {
		t.Fatalf("exec = %s", text)
	}
	shell.mu.Lock()
	form := shell.got
	shell.mu.Unlock()
	if form.Get("pwd") != "s3cret" || form.Get("cmd") != "id" {
		t.Fatalf("the target saw %v", form)
	}
	receipts := cp.receipts()
	if len(receipts) != 1 {
		t.Fatalf("receipts = %d, want 1", len(receipts))
	}
	op, _ := receipts[0]["op"].(map[string]any)
	if op["kind"] != "exec" {
		t.Fatalf("receipt op = %v", receipts[0]["op"])
	}
	result, _ := receipts[0]["result"].(map[string]any)
	if result["output"] != "uid=0(root)\n" {
		t.Fatalf("receipt result = %v", result)
	}
}

// A failed operation reports its error and still carries the receipt, so the
// ledger knows the shell was tried.
func TestExecReportsAFailedOperation(t *testing.T) {
	cp := newFakeControlPlane(t)
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusInternalServerError)
	}))
	t.Cleanup(dead.Close)
	cp.rows[0]["url"] = dead.URL + "/s.jsp"

	text, err := execute(t, toolSet(t, "node-1")["webshell_exec"], turnContext(cp), `{"id":"sh_1","command":"id"}`)
	if err != nil {
		t.Fatalf("a failed operation must return its result, not a tool error: %v", err)
	}
	if !strings.Contains(text, `"error"`) {
		t.Fatalf("exec = %s", text)
	}
	if receipts := cp.receipts(); len(receipts) != 1 || receipts[0]["error"] == nil {
		t.Fatalf("receipts = %v", receipts)
	}
}

func TestExecRefusesAnUnknownShellAndABlankCommand(t *testing.T) {
	cp := newFakeControlPlane(t)
	tools := toolSet(t, "node-1")
	if _, err := execute(t, tools["webshell_exec"], turnContext(cp), `{"id":"sh_missing","command":"id"}`); err == nil || !strings.Contains(err.Error(), "not in the project ledger") {
		t.Fatalf("unknown shell = %v", err)
	}
	if _, err := execute(t, tools["webshell_exec"], turnContext(cp), `{"id":"sh_1","command":"  "}`); err == nil || !strings.Contains(err.Error(), "command is required") {
		t.Fatalf("blank command = %v", err)
	}
}

// A minted registration returns the file to deploy once and binds the row to
// this node, so the operator's console can later run it from the same vantage.
func TestRegisterMintsAndBindsTheNode(t *testing.T) {
	cp := newFakeControlPlane(t)
	text, err := execute(t, toolSet(t, "node-7")["webshell_register"], turnContext(cp), `{"url":"http://target.example/shell.php","shell_type":"php"}`)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out["payload"] != "<?php /* minted */" || out["filename"] != "shell.php" || out["id"] != "sh_new" || out["protocol"] != "v2" {
		t.Fatalf("register = %v", out)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.registered) != 1 {
		t.Fatalf("registrations = %d, want 1", len(cp.registered))
	}
	body := cp.registered[0]
	if body["url"] != "http://target.example/shell.php" || body["node_id"] != "node-7" || body["type"] != "php" {
		t.Fatalf("registration body = %v", body)
	}
	if _, ok := body["key"]; ok {
		t.Fatal("a minted registration sent key material")
	}
}

// Adopting a shell already on the target passes the material through unchanged.
func TestRegisterAdoptsWithMaterial(t *testing.T) {
	cp := newFakeControlPlane(t)
	_, err := execute(t, toolSet(t, "")["webshell_register"], turnContext(cp),
		`{"url":"http://target.example/old.php","protocol":"legacy","password":"hunter2"}`)
	if err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	body := cp.registered[0]
	if body["password"] != "hunter2" || body["protocol"] != "legacy" {
		t.Fatalf("adoption body = %v", body)
	}
	if _, ok := body["node_id"]; ok {
		t.Fatalf("an empty node id was sent: %v", body)
	}
}

func TestRegisterRefusesANonHTTPAddress(t *testing.T) {
	cp := newFakeControlPlane(t)
	if _, err := execute(t, toolSet(t, "")["webshell_register"], turnContext(cp), `{"url":"file:///etc/passwd"}`); err == nil || !strings.Contains(err.Error(), "http(s)") {
		t.Fatalf("non-http url = %v", err)
	}
}

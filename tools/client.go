package tools

// The platform client behind the webshell tools: the run's own identity
// ($ZRCIN_AUTH) against the participant API ($ZRCIN_AGENT), both delivered in
// the per-turn tool environment. A turn without them makes every tool
// unavailable instead of guessing a URL; the ledger and the credential travel
// nowhere else.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	shell "github.com/c1ayooo/4zwebshell/webshell"
	"github.com/chainreactors/cyber/core/operation"
)

// shellRequestTimeout bounds one exchange with a target shell.
const shellRequestTimeout = 20 * time.Second

// platform is one turn's view of the control plane.
type platform struct {
	base string
	auth string
	http *http.Client
}

// platformForTurn reads the session environment the control plane attached to
// this turn. Missing values are an explicit unavailability, not a default.
func platformForTurn(ctx context.Context) (*platform, error) {
	env := map[string]string{}
	for _, pair := range operation.ToolEnvFromContext(ctx) {
		if key, value, ok := strings.Cut(pair, "="); ok {
			env[strings.TrimSpace(key)] = value
		}
	}
	base := strings.TrimRight(strings.TrimSpace(env["ZRCIN_AGENT"]), "/")
	auth := strings.TrimSpace(env["ZRCIN_AUTH"])
	if base == "" || auth == "" {
		return nil, fmt.Errorf("this turn carries no session identity ($ZRCIN_AGENT/$ZRCIN_AUTH are unset): webshell tools are unavailable")
	}
	return &platform{base: base, auth: auth, http: &http.Client{Timeout: 60 * time.Second}}, nil
}

// shellRow is a ledger row as the participant API shows it.
type shellRow struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Type        string `json:"type"`
	Protocol    string `json:"protocol"`
	NodeID      string `json:"node_id,omitempty"`
	Target      string `json:"target,omitempty"`
	Source      string `json:"source"`
	Status      string `json:"status"`
	Note        string `json:"note,omitempty"`
	LastOutput  string `json:"last_output,omitempty"`
	LastChecked string `json:"last_checked,omitempty"`
}

// registration is the response to POST /shells: the row plus, for a minted
// shell, the file to deploy. The file carries the key and is shown once.
type registration struct {
	Shell   shellRow `json:"shell"`
	Payload *payload `json:"payload"`
}

type payload struct {
	Filename string `json:"filename"`
	Content  string `json:"content"`
	SHA256   string `json:"sha256"`
}

// credentialWire mirrors webshell.Credential's wire form; Key arrives base64.
type credentialWire struct {
	Type     string `json:"type"`
	Protocol string `json:"protocol"`
	Password string `json:"password,omitempty"`
	Key      []byte `json:"key,omitempty"`
	Carrier  string `json:"carrier,omitempty"`
}

func (p *platform) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, reader)
	if err != nil {
		return err
	}
	// $ZRCIN_AUTH is documented as a ready-to-use "Authorization: Bearer …"
	// line; a bare token is accepted as well, because a hand-built environment
	// often carries only the token.
	if name, value, ok := strings.Cut(p.auth, ":"); ok && strings.Contains(strings.ToLower(name), "authorization") {
		req.Header.Set(strings.TrimSpace(name), strings.TrimSpace(value))
	} else {
		req.Header.Set("Authorization", "Bearer "+p.auth)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("control plane unreachable: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &refusal)
		msg := strings.TrimSpace(refusal.Error)
		if msg == "" {
			msg = fmt.Sprintf("control plane answered HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("%s", msg)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (p *platform) list(ctx context.Context) ([]shellRow, error) {
	var out struct {
		Shells []shellRow `json:"shells"`
	}
	if err := p.do(ctx, http.MethodGet, "/shells", nil, &out); err != nil {
		return nil, err
	}
	return out.Shells, nil
}

// shell resolves one row. The participant face lists rather than exposing a
// single-row read, so the lookup is a filter over the project's ledger.
func (p *platform) shell(ctx context.Context, id string) (shellRow, error) {
	rows, err := p.list(ctx)
	if err != nil {
		return shellRow{}, err
	}
	for _, row := range rows {
		if row.ID == id {
			return row, nil
		}
	}
	return shellRow{}, fmt.Errorf("webshell %s is not in the project ledger (webshell_list shows the ids)", id)
}

// credential fetches the plaintext connection material of one shell.
func (p *platform) credential(ctx context.Context, id string) (shell.Credential, error) {
	var wire credentialWire
	if err := p.do(ctx, http.MethodGet, "/shells/"+url.PathEscape(id)+"/credential", nil, &wire); err != nil {
		return shell.Credential{}, err
	}
	cred := shell.Credential{Type: wire.Type, Protocol: wire.Protocol, Password: wire.Password, Key: wire.Key, Carrier: wire.Carrier}
	if err := cred.Validate(); err != nil {
		return shell.Credential{}, err
	}
	return cred, nil
}

func (p *platform) register(ctx context.Context, body map[string]any) (registration, error) {
	var out registration
	err := p.do(ctx, http.MethodPost, "/shells", body, &out)
	return out, err
}

// recordOutcome reports what an operation observed. It is bookkeeping: the
// caller keeps the operation's result even when the receipt fails.
func (p *platform) recordOutcome(ctx context.Context, id string, op shell.Op, res shell.Result, runErr error) error {
	body := map[string]any{"op": op, "result": receipt(op, res)}
	if runErr != nil {
		body["error"] = runErr.Error()
	}
	return p.do(ctx, http.MethodPost, "/shells/"+url.PathEscape(id)+"/outcome", body, nil)
}

// receipt trims an operation's result to what the platform uses to judge it:
// output and liveness, never a file chunk the ledger would only re-store.
func receipt(op shell.Op, res shell.Result) shell.Result {
	switch op.Kind {
	case shell.OpExec:
		return shell.Result{Output: res.Output}
	case shell.OpPing:
		return shell.Result{Alive: res.Alive, Message: res.Message}
	case shell.OpRemove:
		return shell.Result{Removed: res.Removed, Output: res.Output, Message: res.Message}
	default:
		return shell.Result{}
	}
}

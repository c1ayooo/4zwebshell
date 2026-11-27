package tools

// The tools the model calls to manage webshells (docs/18 of 4zrcin). They
// follow the harness's typed-tool template — Name/Description/Definition plus
// Execute parsing arguments through coretool.ParseArgs — and the 4zreco tool
// surface (list/register/exec/files/info/remove), so the model's vocabulary is
// the same as the operator console's operation table.
//
// Every operation runs in this process: the traffic leaves the node that hosts
// the run, and the ledger (with the sealed credential) stays in the control
// plane.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	shell "github.com/c1ayooo/4zwebshell/webshell"
	aop "github.com/chainreactors/cyber/aop"
	coretool "github.com/chainreactors/cyber/core/tool"
)

// Config configures the webshell tools.
type Config struct {
	// NodeID is this node's identity: a shell the model registers is bound to
	// it, so the operator's console can later run that shell from the same
	// vantage. Empty leaves the binding to the platform.
	NodeID string
}

// Tools owns the webshell tool set.
type Tools struct {
	nodeID string
}

func New(config Config) *Tools { return &Tools{nodeID: strings.TrimSpace(config.NodeID)} }

func (t *Tools) Tools() ([]coretool.Tool, error) {
	return []coretool.Tool{
		&listTool{},
		&registerTool{nodeID: t.nodeID},
		&execTool{},
		&filesTool{},
		&infoTool{},
		&removeTool{},
	}, nil
}

// opFailed is an operation that ran and failed: its partial result is still
// worth reporting, and the tool must not mistake it for "could not act".
type opFailed struct {
	result shell.Result
	err    error
}

func (e *opFailed) Error() string { return e.err.Error() }

// runOp resolves one shell in the ledger, runs the operation here, records what
// it observed, and returns the operation's result. A failure before the shell
// was reached comes back as a plain error (the tool could not act); a failure
// the shell itself produced comes back as *opFailed carrying the result.
func runOp(ctx context.Context, id string, op shell.Op, proxy string) (shell.Result, error) {
	if strings.TrimSpace(id) == "" {
		return shell.Result{}, fmt.Errorf("id is required (webshell_list shows the ids)")
	}
	p, err := platformForTurn(ctx)
	if err != nil {
		return shell.Result{}, err
	}
	row, err := p.shell(ctx, id)
	if err != nil {
		return shell.Result{}, err
	}
	cred, err := p.credential(ctx, id)
	if err != nil {
		return shell.Result{}, err
	}
	client := shell.NewDeepClient(shellRequestTimeout)
	if proxy = strings.TrimSpace(proxy); proxy != "" {
		client = shell.NewDeepClientWithProxy(shellRequestTimeout, proxy)
	}
	res, runErr := shell.Run(ctx, client, row.URL, cred, op)
	// The receipt is bookkeeping: a failed record must not hide the result.
	_ = p.recordOutcome(ctx, id, op, res, runErr)
	if runErr != nil {
		return res, &opFailed{result: res, err: runErr}
	}
	return res, nil
}

// failureOf reports the operation's own error, and whether the tool must stop
// instead (a platform or lookup failure).
func failureOf(err error, out map[string]any) error {
	if err == nil {
		return nil
	}
	var failed *opFailed
	if errors.As(err, &failed) {
		out["error"] = failed.err.Error()
		return nil
	}
	return err
}

func jsonText(value any) (*aop.ToolResult, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return coretool.TextResult(string(raw)), nil
}

// ---- webshell_list ----

type listArgs struct{}

type listTool struct{}

func (t *listTool) Name() string { return "webshell_list" }
func (t *listTool) Description() string {
	return "List this project's managed webshells (no credentials). Each row carries the id the other webshell_* tools take, the address, the wire protocol, the node operations run from, and the last observed status."
}
func (t *listTool) Definition() *aop.ToolDefinition {
	return coretool.Def(t.Name(), t.Description(), listArgs{})
}
func (t *listTool) Execute(ctx context.Context, arguments string) (*aop.ToolResult, error) {
	if _, err := coretool.ParseArgs[listArgs](arguments); err != nil {
		return nil, err
	}
	p, err := platformForTurn(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	return jsonText(map[string]any{"webshells": rows})
}

// ---- webshell_register ----

type registerArgs struct {
	URL       string `json:"url" jsonschema:"description=Shell URL (required), e.g. http://10.9.9.2/shell.php"`
	ShellType string `json:"shell_type,omitempty" jsonschema:"description=php / jsp / aspx, default php"`
	Protocol  string `json:"protocol,omitempty" jsonschema:"description=v2 (default; the key never travels) or legacy (adopt an existing plaintext shell)"`
	Password  string `json:"password,omitempty" jsonschema:"description=legacy: the connect password of the shell already on the target"`
	Key       string `json:"key,omitempty" jsonschema:"description=v2 adoption: the key from the deployed file's {{KEY}} placeholder (base64)"`
	Carrier   string `json:"carrier,omitempty" jsonschema:"description=v2 adoption: the carrier header/form field from the deployed file"`
	Name      string `json:"name,omitempty" jsonschema:"description=Display name"`
	NodeID    string `json:"node_id,omitempty" jsonschema:"description=Vantage node id; defaults to the node hosting this run"`
	Target    string `json:"target,omitempty" jsonschema:"description=Owning target; defaults to the URL"`
	Note      string `json:"note,omitempty" jsonschema:"description=Free-form note"`
}

type registerTool struct{ nodeID string }

func (t *registerTool) Name() string { return "webshell_register" }
func (t *registerTool) Description() string {
	return "Register a webshell in the project ledger. With no connection material the platform mints one: a fresh key, a random carrier and the file to deploy, returned once (its content carries the key — deploy it with your own file/upload tools and do not paste the key into the conversation). With a key/carrier (v2) or a password (legacy) it adopts a shell already on the target. The row is bound to the vantage node."
}
func (t *registerTool) Definition() *aop.ToolDefinition {
	return coretool.Def(t.Name(), t.Description(), registerArgs{})
}
func (t *registerTool) Execute(ctx context.Context, arguments string) (*aop.ToolResult, error) {
	args, err := coretool.ParseArgs[registerArgs](arguments)
	if err != nil {
		return nil, err
	}
	url := strings.TrimSpace(args.URL)
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("url must be an absolute http(s) address")
	}
	p, err := platformForTurn(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"url": url}
	if v := strings.TrimSpace(args.ShellType); v != "" {
		body["type"] = v
	}
	if v := strings.TrimSpace(args.Protocol); v != "" {
		body["protocol"] = v
	}
	if v := strings.TrimSpace(args.Password); v != "" {
		body["password"] = v
	}
	if v := strings.TrimSpace(args.Key); v != "" {
		body["key"] = v
	}
	if v := strings.TrimSpace(args.Carrier); v != "" {
		body["carrier"] = v
	}
	if v := strings.TrimSpace(args.Name); v != "" {
		body["name"] = v
	}
	if v := strings.TrimSpace(args.Target); v != "" {
		body["target"] = v
	}
	if v := strings.TrimSpace(args.Note); v != "" {
		body["note"] = v
	}
	node := strings.TrimSpace(args.NodeID)
	if node == "" {
		node = t.nodeID
	}
	if node != "" {
		body["node_id"] = node
	}
	created, err := p.register(ctx, body)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"id": created.Shell.ID, "protocol": created.Shell.Protocol, "status": created.Shell.Status}
	if created.Payload != nil {
		out["filename"] = created.Payload.Filename
		out["payload"] = created.Payload.Content
		out["sha256"] = created.Payload.SHA256
		out["payload_note"] = "Deploy this file to the target with your own file/upload tools and then call webshell_exec or webshell_info to confirm it answers. The key is baked into the file; do not repeat it elsewhere."
	}
	return jsonText(out)
}

// ---- webshell_exec ----

type execArgs struct {
	ID      string `json:"id" jsonschema:"description=Ledger id (webshell_list)"`
	Command string `json:"command" jsonschema:"description=Command to run (POSIX shell; cmd syntax on Windows targets)"`
	Proxy   string `json:"proxy,omitempty" jsonschema:"description=Optional upstream proxy, e.g. socks5://127.0.0.1:1080"`
}

type execTool struct{}

func (t *execTool) Name() string { return "webshell_exec" }
func (t *execTool) Description() string {
	return "Run one command through a managed webshell and return its output (v2 encrypted channel; output is cut at 64 KiB). The command and output belong to the evidence chain."
}
func (t *execTool) Definition() *aop.ToolDefinition {
	return coretool.Def(t.Name(), t.Description(), execArgs{})
}
func (t *execTool) Execute(ctx context.Context, arguments string) (*aop.ToolResult, error) {
	args, err := coretool.ParseArgs[execArgs](arguments)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Command) == "" {
		return nil, fmt.Errorf("command is required")
	}
	res, runErr := runOp(ctx, args.ID, shell.Op{Kind: shell.OpExec, Command: args.Command}, args.Proxy)
	out := map[string]any{"id": args.ID, "output": res.Output}
	if err := failureOf(runErr, out); err != nil {
		return nil, err
	}
	return jsonText(out)
}

// ---- webshell_files ----

type filesArgs struct {
	ID        string `json:"id" jsonschema:"description=Ledger id (webshell_list; v2 shells only)"`
	Op        string `json:"op" jsonschema:"description=list | read | write | delete | rename | mkdir | chmod"`
	Path      string `json:"path" jsonschema:"description=Target path"`
	Offset    int64  `json:"offset,omitempty" jsonschema:"description=read/write start offset in bytes"`
	Length    int    `json:"length,omitempty" jsonschema:"description=read length in bytes (default 64 KiB, max 256 KiB)"`
	Data      string `json:"data,omitempty" jsonschema:"description=write: the text to write (binary: base64 plus a note)"`
	Start     bool   `json:"start,omitempty" jsonschema:"description=write: truncate before writing (use with offset 0)"`
	Target    string `json:"target,omitempty" jsonschema:"description=rename: destination path"`
	Mode      string `json:"mode,omitempty" jsonschema:"description=chmod: permission, e.g. 0644"`
	Recursive bool   `json:"recursive,omitempty" jsonschema:"description=delete: remove recursively"`
	Proxy     string `json:"proxy,omitempty" jsonschema:"description=Optional upstream proxy"`
}

type filesTool struct{}

func (t *filesTool) Name() string { return "webshell_files" }
func (t *filesTool) Description() string {
	return "Operate files through a managed v2 webshell: list/read/write/delete/rename/mkdir/chmod. Reads are chunked (256 KiB blocks, 512 KiB cap); writes are one block of at most 256 KiB with offset+start for resume."
}
func (t *filesTool) Definition() *aop.ToolDefinition {
	return coretool.Def(t.Name(), t.Description(), filesArgs{})
}
func (t *filesTool) Execute(ctx context.Context, arguments string) (*aop.ToolResult, error) {
	args, err := coretool.ParseArgs[filesArgs](arguments)
	if err != nil {
		return nil, err
	}
	op := shell.Op{
		Kind: shell.OpFiles, File: strings.ToLower(strings.TrimSpace(args.Op)), Path: args.Path,
		Offset: args.Offset, Length: args.Length, Data: []byte(args.Data), Start: args.Start,
		Target: args.Target, Mode: args.Mode, Recursive: args.Recursive,
	}
	res, runErr := runOp(ctx, args.ID, op, args.Proxy)
	out := map[string]any{"id": args.ID}
	switch {
	case res.Files != nil:
		out["files"] = res.Files
	case res.Chunk != nil:
		// A text file is worth showing; a binary read is only measured.
		chunk := res.Chunk
		out["path"], out["offset"], out["size"], out["eof"] = chunk.Path, chunk.Offset, chunk.Size, chunk.EOF
		if isText(chunk.Data) {
			out["data"] = string(chunk.Data)
		} else {
			out["data_base64"] = base64String(chunk.Data)
			out["binary"] = true
		}
	case res.Written != nil:
		out["written"] = res.Written
	}
	if err := failureOf(runErr, out); err != nil {
		return nil, err
	}
	return jsonText(out)
}

// ---- webshell_info ----

type infoArgs struct {
	ID    string `json:"id" jsonschema:"description=Ledger id (webshell_list; v2 PHP shells implement this)"`
	Proxy string `json:"proxy,omitempty" jsonschema:"description=Optional upstream proxy"`
}

type infoTool struct{}

func (t *infoTool) Name() string { return "webshell_info" }
func (t *infoTool) Description() string {
	return "Ask a managed webshell for its runtime details (OS, PHP version, user, cwd, disable_functions, open_basedir). Only v2 PHP shells implement this; JSP/ASPX and legacy shells do not."
}
func (t *infoTool) Definition() *aop.ToolDefinition {
	return coretool.Def(t.Name(), t.Description(), infoArgs{})
}
func (t *infoTool) Execute(ctx context.Context, arguments string) (*aop.ToolResult, error) {
	args, err := coretool.ParseArgs[infoArgs](arguments)
	if err != nil {
		return nil, err
	}
	res, runErr := runOp(ctx, args.ID, shell.Op{Kind: shell.OpInfo}, args.Proxy)
	out := map[string]any{"id": args.ID}
	if res.Info != nil {
		out["info"] = res.Info
	}
	if err := failureOf(runErr, out); err != nil {
		return nil, err
	}
	return jsonText(out)
}

// ---- webshell_remove ----

type removeArgs struct {
	ID    string `json:"id" jsonschema:"description=Ledger id (webshell_list; v2 shells only)"`
	Proxy string `json:"proxy,omitempty" jsonschema:"description=Optional upstream proxy"`
}

type removeTool struct{}

func (t *removeTool) Name() string { return "webshell_remove" }
func (t *removeTool) Description() string {
	return "Withdraw a managed webshell: a v2 shell deletes its own file and the removal is verified by an independent probe, then the ledger marks it removed. A legacy shell cannot delete itself and must be removed on the target by hand."
}
func (t *removeTool) Definition() *aop.ToolDefinition {
	return coretool.Def(t.Name(), t.Description(), removeArgs{})
}
func (t *removeTool) Execute(ctx context.Context, arguments string) (*aop.ToolResult, error) {
	args, err := coretool.ParseArgs[removeArgs](arguments)
	if err != nil {
		return nil, err
	}
	res, runErr := runOp(ctx, args.ID, shell.Op{Kind: shell.OpRemove}, args.Proxy)
	out := map[string]any{"id": args.ID, "removed": res.Removed, "verify": res.Message, "delete_output": res.Output}
	if err := failureOf(runErr, out); err != nil {
		return nil, err
	}
	return jsonText(out)
}

// isText reports whether a chunk can be shown to the model as text.
func isText(data []byte) bool {
	return utf8.Valid(data) && !strings.ContainsRune(string(data), 0)
}

func base64String(data []byte) string { return base64.StdEncoding.EncodeToString(data) }

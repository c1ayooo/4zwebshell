// Package webshell installs the webshell management tools (docs/18 of 4zrcin):
// the model registers shells, runs operations and manages files on them, while
// the ledger and the sealed credential stay in the control plane.
package extension

import (
	"context"

	webtools "github.com/c1ayooo/4zwebshell/tools"
	"github.com/chainreactors/cyber/core/extension"
)

// Config configures the extension. It mirrors the tools package's, so a
// product assembly imports this package only.
type Config struct {
	// NodeID is this node's identity: a shell the model registers is bound to
	// it, so the operator's console can later run that shell from the same
	// vantage. Empty leaves the binding to the platform.
	NodeID string
}

// Extension installs the tool set. It owns no resource: every call resolves the
// turn's identity from the tool environment, so nothing outlives a turn.
type Extension struct {
	config webtools.Config
}

func New(config Config) *Extension { return &Extension{config: webtools.Config{NodeID: config.NodeID}} }

func (e *Extension) Load(scope *extension.Scope) error {
	tools, err := webtools.New(e.config).Tools()
	if err != nil {
		return err
	}
	return extension.Add(scope, tools...)
}

func (e *Extension) Close(context.Context) error { return nil }

var _ extension.Extension = (*Extension)(nil)

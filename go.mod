module github.com/c1ayooo/4zwebshell

go 1.26.0

require github.com/chainreactors/cyber v0.0.0

require github.com/chainreactors/cyber/aop v0.0.0

require (
	github.com/aymanbagabas/go-pty v0.2.3 // indirect
	github.com/bahlo/generic-list-go v0.2.0 // indirect
	github.com/buger/jsonparser v1.1.2 // indirect
	github.com/chainreactors/utils/proc v0.0.0-20261002195803-fc9e07c4b4fd // indirect
	github.com/creack/pty v1.1.24 // indirect
	github.com/invopop/jsonschema v0.14.0 // indirect
	github.com/pb33f/ordered-map/v2 v2.3.1 // indirect
	github.com/u-root/u-root v0.16.0 // indirect
	go.yaml.in/yaml/v4 v4.0.0-rc.2 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/term v0.46.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	mvdan.cc/sh/v3 v3.14.1 // indirect
)

// The tools and extension packages implement the harness's own contracts
// (core/tool, core/extension, aop), so they build against the fork checkout.
// The library package (webshell) depends on nothing outside the standard
// library; 4zrcin and zrcin-node import it without pulling the harness.
replace github.com/chainreactors/cyber => ../cyber-harness

replace github.com/chainreactors/cyber/aop => ../cyber-harness/aop

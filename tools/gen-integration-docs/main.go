// gen-integration-docs writes integrations/README.md and integrations/docs/<id>.md from
// the catalog entries. Run it from the repository root after changing an entry:
//
//	go run ./tools/gen-integration-docs
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/Weaverlab-xyz/Credential-Gateway/integrations"
)

func main() {
	entries, err := integrations.Load()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join("integrations", "docs"), 0o755); err != nil { //nolint:gosec // public documentation
		log.Fatal(err)
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil { //nolint:gosec // public documentation
			log.Fatal(err)
		}
	}
	for _, e := range entries {
		write(filepath.Join("integrations", "docs", e.ID+".md"), integrations.RenderDoc(e))
	}
	write(filepath.Join("integrations", "README.md"), integrations.RenderIndex(entries))
	fmt.Printf("wrote integrations/README.md and %d pages in integrations/docs/\n", len(entries))
}

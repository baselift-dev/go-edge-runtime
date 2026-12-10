// Command eszip-contract parses release artifacts with the same parser used by
// the Go runtime and emits stable metadata for the production release gate.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/zhangjunzhao/go-edge-runtime/internal/eszip"
)

type result struct {
	Path     string `json:"path"`
	Modules  int    `json:"modules"`
	Checksum byte   `json:"checksum"`
	NPMRoots int    `json:"npm_roots"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "at least one ESZIP path is required")
		os.Exit(2)
	}
	rows := make([]result, 0, len(os.Args)-1)
	for _, path := range os.Args[1:] {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			os.Exit(1)
		}
		archive, err := eszip.Parse(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			os.Exit(1)
		}
		if len(archive.Modules) == 0 {
			fmt.Fprintf(os.Stderr, "%s: empty module graph\n", path)
			os.Exit(1)
		}
		rows = append(rows, result{
			Path: path, Modules: len(archive.Modules), Checksum: archive.Checksum,
			NPMRoots: len(archive.NPMRoots),
		})
	}
	if err := json.NewEncoder(os.Stdout).Encode(rows); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

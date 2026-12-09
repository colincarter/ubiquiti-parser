//go:build !baremetal

// The audit reads source files, so it doesn't run on a microcontroller,
// which has no filesystem.

package parser

import (
	goparser "go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"testing"
)

// TestNoUnsafeCode fails if the parser or the command imports unsafe or uses
// cgo, the only ways to get unchecked memory access in Go.
func TestNoUnsafeCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	cmdFiles, err := filepath.Glob("../cmd/*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, cmdFiles...)
	if len(files) < 3 {
		t.Fatalf("found only %d Go files to check: %v", len(files), files)
	}

	fset := token.NewFileSet()
	for _, file := range files {
		f, err := goparser.ParseFile(fset, file, nil, goparser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == "unsafe" || path == "C" {
				t.Errorf("%s imports %q", file, path)
			}
		}
	}
}

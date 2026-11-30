// SPDX-License-Identifier: Apache-2.0

package intelloxproof_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"testing"
)

// TestNoLegacyEncodingJSON enforces the module-wide JSON v2 rule using parsed
// imports rather than fragile source-text matching.
func TestNoLegacyEncodingJSON(t *testing.T) {
	t.Helper()
	root := "."
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imported := range file.Imports {
			importPath, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				return err
			}
			if importPath == "encoding/json" {
				t.Errorf("%s imports forbidden legacy JSON package", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

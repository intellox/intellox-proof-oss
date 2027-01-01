// SPDX-License-Identifier: Apache-2.0

package intelloxproof_test

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const spdxHeader = "// SPDX-License-Identifier: Apache-2.0"

type releaseTarget struct {
	goos   string
	goarch string
}

func TestReleaseDeterminism(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("Go toolchain is unavailable")
	}
	root, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	toolchain := pinnedToolchain(t, root)
	targets := []releaseTarget{{goos: runtime.GOOS, goarch: runtime.GOARCH}}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		targets = append(targets, releaseTarget{goos: "linux", goarch: "amd64"})
	}
	available := availableReleaseTargets(t, toolchain)

	for _, target := range targets {
		t.Run(target.goos+"-"+target.goarch, func(t *testing.T) {
			if !available[target] {
				t.Skipf("Go cross-toolchain does not support %s/%s", target.goos, target.goarch)
			}
			for _, program := range []string{"intellox-verify", "intellox-probe", "ix"} {
				t.Run(program, func(t *testing.T) {
					directory := t.TempDir()
					suffix := ""
					if target.goos == "windows" {
						suffix = ".exe"
					}
					first := filepath.Join(directory, "first-"+program+suffix)
					second := filepath.Join(directory, "second-"+program+suffix)
					buildReleaseBinary(t, root, toolchain, target, first, program)
					buildReleaseBinary(t, root, toolchain, target, second, program)
					firstBytes, err := os.ReadFile(first)
					if err != nil {
						t.Fatal(err)
					}
					secondBytes, err := os.ReadFile(second)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(firstBytes, secondBytes) {
						t.Fatalf("%s/%s %s double build is not byte-identical", target.goos, target.goarch, program)
					}
					t.Logf("%s/%s %s: double build byte-identical (%d bytes)", target.goos, target.goarch, program, len(firstBytes))
				})
			}
		})
	}
}

func pinnedToolchain(t *testing.T, root string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "toolchain" {
			return fields[1]
		}
	}
	t.Fatal("go.mod has no pinned toolchain directive")
	return ""
}

func availableReleaseTargets(t *testing.T, toolchain string) map[releaseTarget]bool {
	t.Helper()
	command := exec.Command("go", "tool", "dist", "list")
	command.Env = releaseBuildEnvironment(toolchain, releaseTarget{})
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("list Go targets: %v\n%s", err, output)
	}
	available := make(map[releaseTarget]bool)
	for _, line := range strings.Fields(string(output)) {
		goos, goarch, ok := strings.Cut(line, "/")
		if ok {
			available[releaseTarget{goos: goos, goarch: goarch}] = true
		}
	}
	return available
}

func buildReleaseBinary(t *testing.T, root, toolchain string, target releaseTarget, output, program string) {
	t.Helper()
	command := exec.Command("go", "build", "-trimpath", "-o", output, "./cmd/"+program)
	command.Dir = root
	command.Env = releaseBuildEnvironment(toolchain, target)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build %s/%s %s: %v\n%s", target.goos, target.goarch, program, err, output)
	}
}

func releaseBuildEnvironment(toolchain string, target releaseTarget) []string {
	environment := make([]string, 0, len(os.Environ())+6)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "CGO_ENABLED", "GOFLAGS", "GOFIPS140", "GOOS", "GOARCH", "GOTOOLCHAIN":
			continue
		}
		environment = append(environment, entry)
	}
	environment = append(environment,
		"CGO_ENABLED=0",
		"GOFLAGS=-buildvcs=false",
		"GOTOOLCHAIN="+toolchain,
	)
	if target.goos != "" {
		environment = append(environment, "GOOS="+target.goos, "GOARCH="+target.goarch)
	}
	return environment
}

type cycloneDXDocument struct {
	Schema       string                `json:"$schema"`
	BOMFormat    string                `json:"bomFormat"`
	SpecVersion  string                `json:"specVersion"`
	Version      uint64                `json:"version"`
	Metadata     jsontext.Value        `json:"metadata"`
	Components   []cycloneDXComponent  `json:"components"`
	Dependencies []cycloneDXDependency `json:"dependencies"`
}

type cycloneDXComponent struct {
	BOMRef             string                       `json:"bom-ref"`
	Type               string                       `json:"type"`
	Name               string                       `json:"name"`
	Version            string                       `json:"version"`
	Scope              string                       `json:"scope"`
	Hashes             []cycloneDXHash              `json:"hashes"`
	PURL               string                       `json:"purl"`
	ExternalReferences []cycloneDXExternalReference `json:"externalReferences"`
}

type cycloneDXHash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type cycloneDXExternalReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type cycloneDXDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func TestSBOMValid(t *testing.T) {
	contents, err := os.ReadFile("sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	var document cycloneDXDocument
	if err := json.Unmarshal(contents, &document, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("strict CycloneDX JSON decode: %v", err)
	}
	if document.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", document.BOMFormat)
	}
	if document.SpecVersion != "1.5" {
		t.Fatalf("specVersion = %q, want 1.5", document.SpecVersion)
	}
	if document.Version != 1 {
		t.Fatalf("version = %d, want 1", document.Version)
	}
	var metadata struct {
		Component cycloneDXComponent `json:"component"`
	}
	if err := json.Unmarshal(document.Metadata, &metadata); err != nil {
		t.Fatalf("decode SBOM metadata: %v", err)
	}
	versionBytes, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatal(err)
	}
	expectedVersion := "v" + strings.TrimSpace(string(versionBytes))
	if metadata.Component.Version != expectedVersion {
		t.Fatalf("main component version = %q, want %q", metadata.Component.Version, expectedVersion)
	}
	components := make(map[string]string, len(document.Components))
	for _, component := range document.Components {
		if component.Name == "" || component.Version == "" {
			t.Fatalf("component has empty name or version: %+v", component)
		}
		if _, duplicate := components[component.Name]; duplicate {
			t.Fatalf("duplicate component %q", component.Name)
		}
		components[component.Name] = component.Version
	}
	for _, required := range []string{"github.com/klauspost/compress", "github.com/jackc/pgx/v5"} {
		if components[required] == "" {
			t.Errorf("required component %q is absent", required)
		}
	}
	t.Logf("CycloneDX 1.5 document strictly decoded with %d components", len(components))
}

func TestNoLicenseHeaderMissing(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, walkErr error) error {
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
		contents, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.HasPrefix(contents, []byte(spdxHeader+"\n")) {
			t.Errorf("%s does not start with %q", path, spdxHeader)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

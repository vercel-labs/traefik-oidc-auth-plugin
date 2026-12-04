package traefik_oidc_auth_plugin

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestYaegiCLI executes ./test/yaegi inside the Yaegi v2 CLI with Traefik's plugin sandbox flags (-restricted -aot) when a Yaegi v2 binary is available
func TestYaegiCLI(t *testing.T) {
	var err error
	yaegiBin := os.Getenv("YAEGI_BIN")
	if yaegiBin == "" {
		yaegiBin, err = exec.LookPath("yaegi")
		if err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("yaegi v2 CLI not found in PATH in CI: %v", err)
			}

			t.Skip("yaegi v2 CLI not found in PATH - install github.com/traefik/yaegi/v2/cmd/yaegi@v2.0.0 or set YAEGI_BIN")
		}

		// Distinguish Yaegi v2 from a local Yaegi v1 installation
		helpOut, _ := exec.CommandContext(t.Context(), yaegiBin, "-h").CombinedOutput()
		if !bytes.Contains(helpOut, []byte("-restricted")) {
			if os.Getenv("CI") != "" {
				t.Fatalf("yaegi in PATH (%s) is Yaegi v1, expected Yaegi v2", yaegiBin)
			}

			t.Skipf("yaegi in PATH (%s) is Yaegi v1 - install github.com/traefik/yaegi/v2/cmd/yaegi@v2.0.0 or set YAEGI_BIN", yaegiBin)
		}
	}

	// Note: Unlike Traefik's embedded plugin host (host.LoadKind, GoList: false), the standalone `yaegi` CLI (vm.RunMain) loads packages via `go list`, which populates export-data SSA bodies for instantiated generic functions in transitive dependencies (e.g. encoding/json/v2.UnmarshalFromFunc[*any] in jwx/v4)
	// Passing `-src encoding/json/v2` loads encoding/json/v2 from source under vm.RunMain
	cmd := exec.CommandContext(
		t.Context(),
		yaegiBin,
		"-restricted",
		"-aot",
		"-allow-stale-aot",
		"-src",
		"encoding/json/v2",
		"./test/yaegi",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("yaegi CLI execution failed (%v):\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "PASS:") {
		t.Fatalf("unexpected yaegi CLI output:\n%s", string(out))
	}
}

package daemon

import "testing"

func TestRepoFallbackWithoutBuildFlags(t *testing.T) {
	old := DefaultUpdateRepo
	DefaultUpdateRepo = ""
	defer func() { DefaultUpdateRepo = old }()
	t.Setenv("DAED_NEXT_REPO", "")
	if got := EffectiveUpdateRepo(""); got != "skylink9119/DaeStudio" {
		t.Fatal(got)
	}
	if got := EffectiveUpdateRepo("example/custom"); got != "example/custom" {
		t.Fatal(got)
	}
}

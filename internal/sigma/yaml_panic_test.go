package sigma

import (
	"os"
	"path/filepath"
	"testing"
)

// yamlPanicRule makes yaml.v3 v3.0.1 panic with "hash of unhashable type"
// while it handles the merge key. Found by the nightly fuzz job.
const yamlPanicRule = "<<:\n? 0:"

func TestCompileYAMLPanicIsAnError(t *testing.T) {
	rule, err := Compile([]byte(yamlPanicRule))
	if err == nil || rule != nil {
		t.Fatalf("Compile = (%v, %v), want a nil rule and an error", rule, err)
	}
}

// One rule file that trips the YAML library must be reported, and must not
// stop the good rules beside it from loading.
func TestLoadTreeSurvivesYAMLPanic(t *testing.T) {
	dir := t.TempDir()
	good := "detection:\n  s:\n    Image|endswith: /sh\n  condition: s\n"
	for name, data := range map[string]string{"bad.yml": yamlPanicRule, "good.yml": good} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rules, problems := LoadTree(dir)
	if len(rules) != 1 || rules[0].Name != "good" {
		t.Errorf("rules = %v, want only good", rules)
	}
	if len(problems) != 1 || filepath.Base(problems[0].Path) != "bad.yml" {
		t.Errorf("problems = %v, want only bad.yml", problems)
	}
}

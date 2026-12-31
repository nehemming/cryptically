package cli

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readDoc(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

// TestDocumentation checks that docs/commands.md has every command and option, and no others.
func TestDocumentation(t *testing.T) {
	sections := map[string]string{}
	for part := range strings.SplitSeq(readDoc(t, "docs/commands.md"), "\n## ") {
		title, text, _ := strings.Cut(part, "\n")
		sections[title] = text
	}

	option := regexp.MustCompile(`(?m)^(?:\| | {2})(?:` + "`" + `?-(\w)` + "`" + `?, )?` + "`" + `?--([a-z][a-z-]*)`)

	var check func(group string, from []command)

	check = func(group string, from []command) {
		for _, next := range from {
			name := group + next.name
			if len(next.parts) > 0 {
				check(name+" ", next.parts)

				continue
			}

			section, found := sections["cryptically "+name]
			if use, _ := synopsis(name); !found || !strings.Contains(section, "`"+use+"`") {
				t.Errorf("%s: docs/commands.md does not have %q", name, use)
			}

			var help strings.Builder

			app := &App{Stdout: &help, Stderr: &help}
			if code := app.Run(context.Background(), append(strings.Fields(name), "--help")); code != 0 {
				t.Errorf("%s: got exit code %d", name, code)
			}

			var got, want []string
			for _, match := range option.FindAllStringSubmatch(section, -1) {
				got = append(got, match[1]+"/"+match[2])
			}

			for _, match := range option.FindAllStringSubmatch(help.String(), -1) {
				want = append(want, match[1]+"/"+match[2])
			}

			if !sameSet(got, want) {
				t.Errorf("%s: docs/commands.md has options %v, and the command has %v", name, got, want)
			}
		}
	}

	check("", commands())
}

func sameSet(a, b []string) bool {
	count := map[string]int{}
	for _, next := range a {
		count[next]++
	}

	for _, next := range b {
		count[next]--
	}

	for _, left := range count {
		if left != 0 {
			return false
		}
	}

	return true
}

// TestLinks checks that relative links in the documents lead to a file.
func TestLinks(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)#:]+)(?:#[^)]*)?\)`)

	for _, name := range []string{"README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/commands.md", "docs/cookbook.md", "docs/configuration.md", "docs/format.md", "docs/security.md"} {
		for _, match := range link.FindAllStringSubmatch(readDoc(t, name), -1) {
			if _, err := os.Stat(filepath.Join("..", "..", filepath.Dir(name), match[1])); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

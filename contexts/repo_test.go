package contexts_test

import (
	"strings"
	"testing"

	"github.com/entireio/auth-go/contexts"
)

func mustRepo(t *testing.T, s string) contexts.Repo {
	t.Helper()
	r, err := contexts.ParseRepo(s)
	if err != nil {
		t.Fatalf("ParseRepo(%q): %v", s, err)
	}
	return r
}

func TestParseRepo_Canonical(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"entire://uber.entire.io/et/system/component", "uber.entire.io/et/system/component"},
		{"entire://infosys.entire.io/et/system/component", "infosys.entire.io/et/system/component"},
		{"https://Uber.Entire.io:443/et/System/Component.git/", "uber.entire.io/et/system/component"},
		{"https://user:s3cret@github.com/acme/work.git", "github.com/acme/work"},
		{"ssh://git@github.com:22/acme/work.git", "github.com/acme/work"},
		{"ssh://git@ghe.acme.com:2222/acme/work", "ghe.acme.com:2222/acme/work"},
		{"git@github.com:acme/work.git", "github.com/acme/work"},
		{"http://localhost:8080/et/x", "localhost:8080/et/x"},
		{"localhost:8080/et/x", "localhost:8080/et/x"},
		{"http://[::1]:8080/et/x", "[::1]:8080/et/x"},
		{"http://127.0.0.1/et/x", "127.0.0.1/et/x"},
		{" github.com/acme ", "github.com/acme"},
		{"uber.entire.io", "uber.entire.io"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			got := mustRepo(t, tc.in).String()
			if got != tc.want {
				t.Fatalf("ParseRepo(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if again := mustRepo(t, got).String(); again != got {
				t.Errorf("ParseRepo(%q) = %q, want it to round-trip", got, again)
			}
		})
	}
}

func TestParseRepo_DropsCredentials(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"https://user:s3cret@github.com/acme/work.git",
		"https://s3cret@github.com/acme/work.git",
		"s3cret@github.com:acme/work.git",
	} {
		if got := mustRepo(t, in).String(); strings.Contains(got, "s3cret") {
			t.Errorf("ParseRepo(%q) = %q, which keeps the credential", in, got)
		}
	}
}

func TestParseRepo_Refuses(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"",
		"gh/acme/work",
		"et/system/component",
		"acme",
		"file:///home/me/repo",
		"/home/me/repo",
		"./repo",
		"../repo",
		`C:\src\repo`,
		"https://github.com/acme/../work",
		"github.com/acme//work",
		"https://bad host.com/acme",
	} {
		if r, err := contexts.ParseRepo(in); err == nil {
			t.Errorf("ParseRepo(%q) = %q, want an error", in, r)
		}
	}
}

func TestRepo_Contains(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		key, repo string
		want      bool
	}{
		{"github.com/acme/work", "github.com/acme/work", true},
		{"github.com/acme", "github.com/acme/work", true},
		{"github.com", "github.com/acme/work", true},
		{"github.com/acme", "github.com/acme-labs/work", false},
		{"github.com/acme/work", "github.com/acme", false},
		{"ghe.acme.com/acme", "github.com/acme/work", false},
		{"uber.entire.io/et/system", "infosys.entire.io/et/system/component", false},
		{"localhost:8080/et", "localhost:9090/et/x", false},
	} {
		if got := mustRepo(t, tc.key).Contains(mustRepo(t, tc.repo)); got != tc.want {
			t.Errorf("%s.Contains(%s) = %v, want %v", tc.key, tc.repo, got, tc.want)
		}
	}
	if (contexts.Repo{}).Contains(mustRepo(t, "github.com/acme")) {
		t.Error("the zero Repo contains a repository")
	}
}

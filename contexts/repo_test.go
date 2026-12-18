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
		{"entire://AWS-US-East-2.entire.io:443/gh/Acme/Work.git/", "aws-us-east-2.entire.io/gh/acme/work"},
		{"ENTIRE://aws-us-east-2.entire.io/gh/acme/work", "aws-us-east-2.entire.io/gh/acme/work"},
		{"entire://aws-us-east-2.entire.io/gh/acme/Work.GIT", "aws-us-east-2.entire.io/gh/acme/work"},
		{"entire://aws-us-east-2.entire.io/gh/acme/work.git.git", "aws-us-east-2.entire.io/gh/acme/work"},
		{"entire://user:s3cret@aws-us-east-2.entire.io/gh/acme/work", "aws-us-east-2.entire.io/gh/acme/work"},
		{"entire://localhost:8080/et/x", "localhost:8080/et/x"},
		{"localhost:8080/et/x", "localhost:8080/et/x"},
		{"entire://127.0.0.1/et/x", "127.0.0.1/et/x"},
		{" aws-us-east-2.entire.io/gh/acme ", "aws-us-east-2.entire.io/gh/acme"},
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

func TestParseRepo_Refuses(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"",
		"gh/acme/work",
		"et/system/component",
		"acme",
		"https://aws-us-east-2.entire.io/gh/acme/work",
		"file:///home/me/repo",
		"entire:///gh/acme/work",
		"/home/me/repo",
		"./repo",
		"../repo",
		"entire://aws-us-east-2.entire.io/gh/acme/../work",
		"aws-us-east-2.entire.io/gh/acme//work",
		"entire://bad host.entire.io/gh/acme",
		"uber.entire.io:http/et/x",
	} {
		if r, err := contexts.ParseRepo(in); err == nil {
			t.Errorf("ParseRepo(%q) = %q, want an error", in, r)
		}
	}
}

func TestParseRepo_ErrorNamesSupportedScheme(t *testing.T) {
	t.Parallel()
	_, err := contexts.ParseRepo("https://aws-us-east-2.entire.io/gh/acme/work")
	if err == nil || !strings.Contains(err.Error(), "entire://") {
		t.Fatalf("ParseRepo error = %v, want it to name entire://", err)
	}
}

func TestRepo_Contains(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		key, repo string
		want      bool
	}{
		{"uber.entire.io/et/system/component", "uber.entire.io/et/system/component", true},
		{"uber.entire.io/et/system", "uber.entire.io/et/system/component", true},
		{"uber.entire.io", "uber.entire.io/et/system/component", true},
		{"uber.entire.io/et/system", "uber.entire.io/et/system-2/component", false},
		{"uber.entire.io/et/system/component", "uber.entire.io/et/system", false},
		{"uber.entire.io/et/system", "infosys.entire.io/et/system/component", false},
		{"localhost:8080/et", "localhost:9090/et/x", false},
	} {
		if got := mustRepo(t, tc.key).Contains(mustRepo(t, tc.repo)); got != tc.want {
			t.Errorf("%s.Contains(%s) = %v, want %v", tc.key, tc.repo, got, tc.want)
		}
	}
	if (contexts.Repo{}).Contains(mustRepo(t, "uber.entire.io/et/system")) {
		t.Error("the zero Repo contains a repository")
	}
}

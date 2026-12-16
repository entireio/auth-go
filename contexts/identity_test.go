package contexts_test

import (
	"testing"

	"github.com/entireio/auth-go/contexts"
	"github.com/entireio/auth-go/tokens"
)

const (
	usIssuer = "https://us.auth.entire.io"
	auIssuer = "https://au.auth.entire.io"
)

func identityFile() *contexts.File {
	return &contexts.File{Contexts: []*contexts.Context{
		{Name: "us.auth.entire.io", CoreURL: usIssuer, Sub: "acct-1"},
		{Name: "google-1018@us.auth.entire.io", CoreURL: usIssuer + "/", Sub: "acct-1"},
		{Name: "legacy", CoreURL: usIssuer, LegacyHandle: "hubot"},
		{Name: "octocat@us.auth.entire.io", CoreURL: usIssuer, Sub: "acct-9"},
	}}
}

func TestFindAccount(t *testing.T) {
	t.Parallel()
	f := identityFile()
	for _, tc := range []struct {
		name, issuer, sub, want string
	}{
		{"first of several logins for one account", usIssuer, "acct-1", "us.auth.entire.io"},
		{"issuer with a trailing slash", usIssuer + "/", "acct-9", "octocat@us.auth.entire.io"},
		{"other login server", auIssuer, "acct-1", ""},
		{"unknown account", usIssuer, "acct-404", ""},
		{"empty sub", usIssuer, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ""
			if c := f.FindAccount(tc.issuer, tc.sub); c != nil {
				got = c.Name
			}
			if got != tc.want {
				t.Errorf("FindAccount(%q, %q) = %q, want %q", tc.issuer, tc.sub, got, tc.want)
			}
		})
	}
}

func TestNameFor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		claims *tokens.UnverifiedClaims
		want   string
	}{
		{
			name:   "same account through another provider keeps its context",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-1", Handle: "acme.com:user_x"},
			want:   "us.auth.entire.io",
		},
		{
			name:   "unmigrated context with the same handle",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-7", Handle: "hubot"},
			want:   "legacy",
		},
		{
			name:   "github",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-2", Handle: "octocat"},
			want:   "octocat@au.auth.entire.io",
		},
		{
			name:   "google",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-3", Handle: "google-1018"},
			want:   "google-1018@au.auth.entire.io",
		},
		{
			name:   "workos",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-4", Handle: "acme.com:user_01J8"},
			want:   "acme.com:user_01J8@au.auth.entire.io",
		},
		{
			name:   "name held by another account",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-5", Handle: "octocat"},
			want:   "octocat@us.auth.entire.io-2",
		},
		{
			name:   "no handle",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-6"},
			want:   "acct-6@au.auth.entire.io",
		},
		{
			name: "nil claims",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := identityFile().NameFor(tc.claims); got != tc.want {
				t.Errorf("NameFor = %q, want %q", got, tc.want)
			}
		})
	}
}

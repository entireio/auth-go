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

func TestNameFor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		claims       *tokens.UnverifiedClaims
		want         string
		wantExisting bool
	}{
		{
			name:         "same account through another provider keeps its first context",
			claims:       &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-1", Handle: "acme.com:user_x"},
			want:         "us.auth.entire.io",
			wantExisting: true,
		},
		{
			name:         "issuer differently spelled",
			claims:       &tokens.UnverifiedClaims{Issuer: "HTTPS://US.auth.entire.io:443/", Subject: "acct-9", Handle: "octocat"},
			want:         "octocat@us.auth.entire.io",
			wantExisting: true,
		},
		{
			name:         "unmigrated context with the same handle",
			claims:       &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-7", Handle: "hubot"},
			want:         "legacy",
			wantExisting: true,
		},
		{
			name:   "same account on another login server",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-1", Handle: "octocat"},
			want:   "octocat@au.auth.entire.io",
		},
		{
			name:   "no sub never matches an unmigrated context",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Handle: "newbie"},
			want:   "newbie@us.auth.entire.io",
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
			got, existing := identityFile().NameFor(tc.claims)
			if got != tc.want {
				t.Errorf("NameFor = %q, want %q", got, tc.want)
			}
			if (existing != nil) != tc.wantExisting || (existing != nil && existing.Name != got) {
				t.Errorf("NameFor existing = %+v, want existing=%v named %q", existing, tc.wantExisting, got)
			}
		})
	}
}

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
		label        string
		want         string
		wantExisting bool
	}{
		{
			name:         "same account through another provider keeps its first context",
			claims:       &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-1", Provider: "workos", Handle: "acme.com:user_x"},
			label:        "john",
			want:         "us.auth.entire.io",
			wantExisting: true,
		},
		{
			name:         "issuer differently spelled",
			claims:       &tokens.UnverifiedClaims{Issuer: "HTTPS://US.auth.entire.io:443/", Subject: "acct-9", Provider: "github", Handle: "octocat"},
			want:         "octocat@us.auth.entire.io",
			wantExisting: true,
		},
		{
			name:         "unmigrated context with the same handle",
			claims:       &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-7", Provider: "github", Handle: "hubot"},
			want:         "legacy",
			wantExisting: true,
		},
		{
			name:   "same account on another login server",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-1", Provider: "github", Handle: "octocat"},
			want:   "github:octocat@au.auth.entire.io",
		},
		{
			name:   "no sub never matches an unmigrated context",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Provider: "github", Handle: "hubot"},
			want:   "github:hubot@us.auth.entire.io",
		},
		{
			name:   "username",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-2", Provider: "github", Handle: "alice"},
			label:  "john",
			want:   "john@us.auth.entire.io",
		},
		{
			name:   "provider email",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-3", Provider: "google", Handle: "google-1018"},
			label:  "google:bob@gmail.com",
			want:   "google:bob@gmail.com@au.auth.entire.io",
		},
		{
			name:   "no label",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-4", Provider: "workos", Handle: "acme.com:user_01J8"},
			want:   "workos:acme.com:user_01J8@au.auth.entire.io",
		},
		{
			name:   "name held by another account",
			claims: &tokens.UnverifiedClaims{Issuer: usIssuer, Subject: "acct-5", Provider: "github", Handle: "octo"},
			label:  "octocat",
			want:   "octocat@us.auth.entire.io-2",
		},
		{
			name:   "host taken from the normalised issuer",
			claims: &tokens.UnverifiedClaims{Issuer: "HTTPS://AU.auth.entire.io:443/", Subject: "acct-8", Provider: "github", Handle: "mona"},
			want:   "github:mona@au.auth.entire.io",
		},
		{
			name:   "no provider",
			claims: &tokens.UnverifiedClaims{Issuer: auIssuer, Subject: "acct-6", Handle: "svc"},
			want:   "acct-6@au.auth.entire.io",
		},
		{
			name: "nil claims",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, existing := identityFile().NameFor(tc.claims, tc.label)
			if got != tc.want {
				t.Errorf("NameFor = %q, want %q", got, tc.want)
			}
			if (existing != nil) != tc.wantExisting || (existing != nil && existing.Name != got) {
				t.Errorf("NameFor existing = %+v, want existing=%v named %q", existing, tc.wantExisting, got)
			}
		})
	}
}

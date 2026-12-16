package contexts

import (
	"fmt"
	"net/url"

	"github.com/entireio/auth-go/internal/oauthhttp"
	"github.com/entireio/auth-go/tokens"
)

// NameFor returns the name a login with these token claims is stored under,
// and the context it replaces, if any. A login for an account f already holds
// keeps that context's name, whichever provider it signed in through; so does
// one matching an unmigrated context's handle. Otherwise existing is nil and
// the name is "<label>@<login server host>", with a numeric suffix when a
// different login already holds it. An empty label becomes
// "<provider>:<handle>", such as github:octocat, or the account's sub when the
// claims lack either.
func (f *File) NameFor(claims *tokens.UnverifiedClaims, label string) (name string, existing *Context) {
	if claims == nil {
		return "", nil
	}
	if c := f.findLogin(claims); c != nil {
		return c.Name, c
	}
	if label == "" {
		label = defaultLabel(claims)
	}
	host := oauthhttp.NormalizeOriginURL(claims.Issuer)
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	name = label + "@" + host
	if f.Find(name) == nil {
		return name, nil
	}
	for i := 2; ; i++ {
		if candidate := fmt.Sprintf("%s-%d", name, i); f.Find(candidate) == nil {
			return candidate, nil
		}
	}
}

func defaultLabel(claims *tokens.UnverifiedClaims) string {
	switch {
	case claims.Provider != "" && claims.Handle != "":
		return claims.Provider + ":" + claims.Handle
	case claims.Subject != "":
		return claims.Subject
	default:
		return claims.Handle
	}
}

// findLogin returns the first context on the claims' login server for the
// same account, else the first unmigrated one with the same handle.
func (f *File) findLogin(claims *tokens.UnverifiedClaims) *Context {
	if claims.Subject == "" {
		return nil
	}
	var legacy *Context
	for _, c := range f.ContextsForIssuer(claims.Issuer) {
		switch {
		case c.Sub == claims.Subject:
			return c
		case legacy == nil && claims.Handle != "" && c.needsMigration() && c.LegacyHandle == claims.Handle:
			legacy = c
		}
	}
	return legacy
}

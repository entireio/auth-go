package contexts

import (
	"fmt"
	"net/url"

	"github.com/entireio/auth-go/tokens"
)

// NameFor returns the name a login with these token claims is stored under,
// and the context it replaces, if any. A login for an account f already holds
// keeps that context's name, whichever provider it signed in through; so does
// one matching an unmigrated context's handle. Otherwise existing is nil and
// the name is "<handle>@<login server host>", such as
// octocat@us.auth.entire.io or google-1018…@us.auth.entire.io, with a numeric
// suffix when a different login already holds it. The name isn't updated if
// the handle later changes.
func (f *File) NameFor(claims *tokens.UnverifiedClaims) (name string, existing *Context) {
	if claims == nil {
		return "", nil
	}
	if c := f.findLogin(claims); c != nil {
		return c.Name, c
	}
	label := claims.Handle
	if label == "" {
		label = claims.Subject
	}
	host := claims.Issuer
	if u, err := url.Parse(claims.Issuer); err == nil && u.Host != "" {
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

// findLogin returns the first context on the claims' login server for the
// same account, else the first unmigrated one with the same handle.
func (f *File) findLogin(claims *tokens.UnverifiedClaims) *Context {
	var legacy *Context
	for _, c := range f.ContextsForIssuer(claims.Issuer) {
		switch {
		case claims.Subject != "" && c.Sub == claims.Subject:
			return c
		case legacy == nil && claims.Handle != "" && c.needsMigration() && c.LegacyHandle == claims.Handle:
			legacy = c
		}
	}
	return legacy
}

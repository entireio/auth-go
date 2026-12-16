package contexts

import (
	"fmt"
	"net/url"

	"github.com/entireio/auth-go/tokens"
)

// FindAccount returns the first context on login server issuer for the Entire
// account sub, in on-disk order, or nil.
func (f *File) FindAccount(issuer, sub string) *Context {
	if sub == "" {
		return nil
	}
	for _, c := range f.ContextsForIssuer(issuer) {
		if c.Sub == sub {
			return c
		}
	}
	return nil
}

// NameFor returns the name a login with these token claims is stored under.
// A login for an account f already holds keeps that context's name, whichever
// provider it signed in through. Otherwise the name is "<handle>@<login server
// host>", such as octocat@us.auth.entire.io or
// google-1018…@us.auth.entire.io, with a numeric suffix when a different
// login already holds it. The name isn't updated if the handle later changes.
func (f *File) NameFor(claims *tokens.UnverifiedClaims) string {
	if claims == nil {
		return ""
	}
	if c := f.findLogin(claims); c != nil {
		return c.Name
	}
	label := claims.Handle
	if label == "" {
		label = claims.ProviderID()
	}
	if label == "" {
		label = claims.Subject
	}
	host := claims.Issuer
	if u, err := url.Parse(claims.Issuer); err == nil && u.Host != "" {
		host = u.Host
	}
	name := label + "@" + host
	if f.Find(name) == nil {
		return name
	}
	for i := 2; ; i++ {
		if candidate := fmt.Sprintf("%s-%d", name, i); f.Find(candidate) == nil {
			return candidate
		}
	}
}

func (f *File) findLogin(claims *tokens.UnverifiedClaims) *Context {
	if c := f.FindAccount(claims.Issuer, claims.Subject); c != nil {
		return c
	}
	for _, c := range f.ContextsForIssuer(claims.Issuer) {
		if id := claims.ProviderID(); id != "" && c.ProviderID == id {
			return c
		}
		if claims.Handle != "" && c.ProviderID == "" && c.LegacyHandle == claims.Handle {
			return c
		}
	}
	return nil
}

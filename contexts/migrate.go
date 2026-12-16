package contexts

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/entireio/auth-go/internal/oauthhttp"
	"github.com/entireio/auth-go/tokenmanager"
)

// KeychainAccount is the keychain account c's tokens are stored under: its
// ProviderID, or its LegacyHandle until MigrateLegacyHandles has moved it.
func (c *Context) KeychainAccount() string {
	if c == nil {
		return ""
	}
	if c.ProviderID != "" {
		return c.ProviderID
	}
	return c.LegacyHandle
}

func (c *Context) dropMigratedHandle() {
	if c.ProviderID != "" {
		c.LegacyHandle = ""
	}
}

func (c *Context) needsMigration() bool {
	return c != nil && c.ProviderID == "" && c.LegacyHandle != ""
}

// HandleMigration moves a context's keychain entries from its LegacyHandle to
// its ProviderID. The keychain layout belongs to the caller.
type HandleMigration struct {
	// ClientID and LockDir are the tokenmanager.Config values the caller
	// refreshes these logins with. Each login server's refresh lock is held
	// from Copy to Retire, so no refresh rotates a token mid-move.
	ClientID string
	LockDir  string
	// Copy stores c's tokens under the account its provider ID names, leaving
	// the entries under c.LegacyHandle in place, and returns that provider ID,
	// typically tokens.ParseClaims(accessToken).ProviderID(). Returning ""
	// leaves c as it is, for a login whose tokens are gone or carry no
	// provider claims. It runs under the refresh lock, so it must not use a
	// tokenmanager.Manager for c's login server.
	Copy func(c *Context) (providerID string, err error)
	// Retire deletes the entries c had under legacyHandle. It runs only once
	// contexts.json no longer refers to them.
	Retire func(c *Context, legacyHandle string) error
}

// MigrateLegacyHandles gives every context that has only a LegacyHandle a
// ProviderID. For each login server involved it takes the refresh lock, then
// the contexts.json lock, and holds both while it copies each context's
// keychain entries, rewrites the file without "handle", and retires the old
// entries. A migrated context is never offered to m again, so each login
// migrates once; one that Copy declines or fails, or whose login server's
// lock can't be taken, is retried on the next call. Errors from individual
// contexts are joined; the rest still migrate.
func MigrateLegacyHandles(ctx context.Context, configDir string, m HandleMigration) error {
	if m.Copy == nil || m.Retire == nil || m.ClientID == "" {
		return errors.New("contexts: HandleMigration needs ClientID, Copy and Retire")
	}
	f, err := Load(configDir)
	if err != nil {
		return err
	}
	var issuers []string
	for _, c := range f.Contexts {
		if c.needsMigration() {
			issuers = append(issuers, issuerKey(c))
		}
	}
	if len(issuers) == 0 {
		return nil
	}
	slices.Sort(issuers)
	var errs []error
	locked := map[string]bool{}
	for _, issuer := range slices.Compact(issuers) {
		release, err := tokenmanager.AcquireRefreshLock(ctx, m.LockDir, m.ClientID, issuer)
		if err != nil {
			errs = append(errs, fmt.Errorf("migrate logins on %s: %w", issuer, err))
			continue
		}
		defer release()
		locked[issuer] = true
	}
	if len(locked) == 0 {
		return errors.Join(errs...)
	}
	err = withLock(configDir, func() error {
		return migrateLocked(configDir, m, locked)
	})
	return errors.Join(append(errs, err)...)
}

func migrateLocked(configDir string, m HandleMigration, locked map[string]bool) error {
	f, err := read(configDir)
	if err != nil {
		return err
	}
	var errs []error
	retired := map[*Context]string{}
	for _, c := range f.Contexts {
		if !c.needsMigration() || !locked[issuerKey(c)] {
			continue
		}
		id, err := m.Copy(c)
		if err != nil {
			errs = append(errs, fmt.Errorf("migrate context %q: %w", c.Name, err))
			continue
		}
		if id == "" {
			continue
		}
		retired[c] = c.LegacyHandle
		c.ProviderID = id
		c.LegacyHandle = ""
	}
	if len(retired) == 0 {
		return errors.Join(errs...)
	}
	if err := write(configDir, f); err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, c := range f.Contexts {
		if handle, ok := retired[c]; ok {
			if err := m.Retire(c, handle); err != nil {
				errs = append(errs, fmt.Errorf("retire legacy keychain entries of context %q: %w", c.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func issuerKey(c *Context) string {
	return oauthhttp.NormalizeOriginURL(c.CoreURL)
}

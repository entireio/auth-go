package contexts

import (
	"errors"
	"fmt"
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
	// Copy stores c's tokens under the account its provider ID names, leaving
	// the entries under c.LegacyHandle in place, and returns that provider ID,
	// typically tokens.ParseClaims(accessToken).ProviderID(). Returning ""
	// leaves c as it is, for a login whose tokens are gone or carry no
	// provider claims.
	Copy func(c *Context) (providerID string, err error)
	// Retire deletes the entries c had under legacyHandle. It runs only once
	// contexts.json no longer refers to them.
	Retire func(c *Context, legacyHandle string) error
}

// MigrateLegacyHandles gives every context that has only a LegacyHandle a
// ProviderID, holding the contexts.json lock throughout: it copies the
// context's keychain entries, rewrites the file without "handle", then retires
// the old entries. A migrated context is never offered to m again, so each
// login migrates once; one that Copy declines or fails is retried on the next
// call. Errors from individual contexts are joined; the rest still migrate.
func MigrateLegacyHandles(configDir string, m HandleMigration) error {
	if m.Copy == nil || m.Retire == nil {
		return errors.New("contexts: HandleMigration needs Copy and Retire")
	}
	return withLock(configDir, func() error {
		f, err := read(configDir)
		if err != nil {
			return err
		}
		var errs []error
		retired := map[*Context]string{}
		for _, c := range f.Contexts {
			if !c.needsMigration() {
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
	})
}

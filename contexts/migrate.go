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
// Sub, or its LegacyHandle until MigrateLegacyHandles has moved it.
func (c *Context) KeychainAccount() string {
	if c == nil {
		return ""
	}
	if c.Sub != "" {
		return c.Sub
	}
	return c.LegacyHandle
}

func (c *Context) dropMigratedHandle() {
	if c.Sub != "" {
		c.LegacyHandle = ""
	}
}

func (c *Context) needsMigration() bool {
	return c != nil && c.Sub == "" && c.LegacyHandle != ""
}

// HandleMigration moves a context's keychain entries from its LegacyHandle to
// its Sub. The keychain layout belongs to the caller.
type HandleMigration struct {
	// ClientID and LockDir are the tokenmanager.Config values the caller
	// refreshes these logins with. Each login server's refresh lock is held
	// from Copy to Retire, so no refresh rotates a token mid-move.
	ClientID string
	LockDir  string
	// Copy reads the access token stored for c, stores c's tokens under the
	// keychain account named by its sub claim too, leaving the entries under
	// c.LegacyHandle in place, and returns that sub. It returns "" only when
	// c has no stored token: c is then removed from contexts.json. A keychain
	// that can't be read is an error, which leaves c for the next call.
	//
	// Copy and Retire run under the refresh lock, which isn't reentrant: they
	// must not use a tokenmanager.Manager for c's login server. contexts.json
	// isn't locked while they run, so they can wait on a keychain prompt.
	Copy func(c *Context) (sub string, err error)
	// Retire deletes the entries c had under legacyHandle, for a migrated
	// context and for one Copy found no token for. It runs only once
	// contexts.json no longer refers to them, and never for a context whose
	// legacy handle was already its sub.
	Retire func(c *Context, legacyHandle string) error
}

// MigrateLegacyHandles gives every context that has only a LegacyHandle its
// Sub, and removes those with no stored token, returning them so the caller
// can tell the user to log in again. For each login server involved it takes
// the refresh lock and holds it while it copies each context's keychain
// entries, rewrites the file, and retires the old entries. contexts.json is
// locked only for the rewrite, which skips a context another process changed
// or removed meanwhile. A migrated context is never offered to m again, so
// each login migrates once; one that fails, or whose login server's lock
// can't be taken before ctx ends, is retried on the next call. Errors from
// individual contexts are joined; the rest still migrate.
func MigrateLegacyHandles(ctx context.Context, configDir string, m HandleMigration) (removed []*Context, err error) {
	if m.Copy == nil || m.Retire == nil || m.ClientID == "" {
		return nil, errors.New("contexts: HandleMigration needs ClientID, Copy and Retire")
	}
	f, err := load(ctx, configDir)
	if err != nil {
		return nil, err
	}
	var issuers []string
	for _, c := range f.Contexts {
		if c.needsMigration() {
			issuers = append(issuers, issuerKey(c))
		}
	}
	if len(issuers) == 0 {
		return nil, nil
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
		return nil, errors.Join(errs...)
	}

	// ctx bounds the wait for the refresh locks. A deadline spent there, or
	// on a keychain prompt in Copy, must not discard tokens Copy has moved.
	fileCtx := context.WithoutCancel(ctx)
	if f, err = load(fileCtx, configDir); err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	var copied []legacyMove
	for _, c := range f.Contexts {
		if !c.needsMigration() || !locked[issuerKey(c)] {
			continue
		}
		sub, err := m.Copy(c)
		if err != nil {
			errs = append(errs, fmt.Errorf("migrate context %q: %w", c.Name, err))
			continue
		}
		copied = append(copied, legacyMove{c, c.LegacyHandle, sub})
	}
	if len(copied) == 0 {
		return nil, errors.Join(errs...)
	}

	var recorded []legacyMove
	err = withLock(fileCtx, configDir, func() error {
		var err error
		recorded, removed, err = recordMoves(configDir, copied)
		return err
	})
	if err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	for _, mv := range recorded {
		if mv.handle == mv.c.Sub {
			continue
		}
		if err := m.Retire(mv.c, mv.handle); err != nil {
			errs = append(errs, fmt.Errorf("retire legacy keychain entries of context %q: %w", mv.c.Name, err))
		}
	}
	return removed, errors.Join(errs...)
}

type legacyMove struct {
	c      *Context
	handle string
	sub    string
}

func recordMoves(configDir string, copied []legacyMove) (recorded []legacyMove, removed []*Context, err error) {
	f, err := read(configDir)
	if err != nil {
		return nil, nil, err
	}
	for _, mv := range copied {
		c := f.Find(mv.c.Name)
		if !c.needsMigration() || c.LegacyHandle != mv.handle {
			continue
		}
		mv.c = c
		recorded = append(recorded, mv)
		if mv.sub == "" {
			removed = append(removed, c)
			f.Delete(c.Name)
			continue
		}
		c.Sub = mv.sub
		c.LegacyHandle = ""
	}
	if len(recorded) == 0 {
		return nil, nil, nil
	}
	if err := write(configDir, f); err != nil {
		return nil, nil, err
	}
	return recorded, removed, nil
}

func issuerKey(c *Context) string {
	return oauthhttp.NormalizeOriginURL(c.CoreURL)
}

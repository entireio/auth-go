// Package contexts is the shared login-context store for the Entire CLIs.
//
// One file, contexts.json in the caller's config directory, holds a list of
// named logins (login server, account, keychain slot) and
// current_context, the default login. Every CLI that reads or writes the file
// goes through this package, so they agree on its semantics.
//
// Fields this package does not model, at the top level and on each context,
// survive a load and save unchanged, so a binary built against an older
// version never strips fields a newer one wrote.
//
// The file is written 0600 by atomic temp+rename, inside a 0700 directory,
// under an exclusive advisory lock on contexts.json.lock. A symlinked or
// non-regular contexts.json is refused, as is a relative config directory.
//
// Code that also holds a tokenmanager refresh lock takes that lock first and
// this one second, as MigrateLegacyHandles does.
package contexts

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/entireio/auth-go/internal/oauthhttp"
	"github.com/entireio/auth-go/internal/proclock"
)

// Context is one stored login.
type Context struct {
	// Name is the user-facing identifier.
	Name string `json:"name"`
	// CoreURL is the login server URL, taken from the login token's iss claim.
	CoreURL string `json:"core_url"`
	// Sub is the Entire account ID, the login token's sub claim, and the
	// keychain account the login's tokens are stored under. One account can
	// sign in through several providers; they all share a Sub.
	Sub string `json:"sub,omitempty"`

	LegacyHandle string `json:"handle,omitempty"`

	// KeychainService is the OS-keyring slot holding the access token; the
	// refresh token lives at KeychainService+":refresh".
	KeychainService string `json:"keychain_service"`
	// JurisdictionAudiences lists audiences that older releases filed a
	// jurisdiction access token for, so logout can delete those leftovers.
	JurisdictionAudiences []string `json:"jurisdiction_audiences,omitempty"`

	extra map[string]json.RawMessage
}

// File is the contents of contexts.json.
type File struct {
	// CurrentContext names the default login. Empty until the first login, and
	// after the current login is deleted.
	CurrentContext string `json:"current_context,omitempty"`
	// Contexts is kept in on-disk order so listings stay stable across saves.
	Contexts []*Context `json:"contexts,omitempty"`
	// Bindings maps a repository, or a host or path prefix of them, in
	// Repo.String form, to the name of the context that acts on it. Use Bind,
	// Unbind and BindingFor rather than editing it directly.
	Bindings map[string]string `json:"bindings,omitempty"`

	extra map[string]json.RawMessage
}

// FileName is the name of the contexts file inside the config directory.
const FileName = "contexts.json"

const lockTimeout = 5 * time.Second

// FilePath returns the path of contexts.json under configDir, creating
// configDir as a private (0700) directory if needed and removing group and
// other access from an existing one. configDir must be absolute.
func FilePath(configDir string) (string, error) {
	if err := requireAbsolute(configDir); err != nil {
		return "", err
	}
	if err := ensurePrivateDir(configDir); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	return filepath.Join(configDir, FileName), nil
}

// Load reads contexts.json under configDir. A missing or empty file yields an
// empty *File. Entries that are null or have no name are dropped, since
// nothing can address them.
func Load(configDir string) (*File, error) {
	return load(context.Background(), configDir)
}

func load(ctx context.Context, configDir string) (*File, error) {
	var f *File
	err := withLock(ctx, configDir, func() error {
		var err error
		f, err = read(configDir)
		return err
	})
	return f, err
}

// Save writes f to contexts.json under configDir. Prefer Modify for any
// read-modify-write: Load followed by Save races concurrent writers.
func Save(configDir string, f *File) error {
	return withLock(context.Background(), configDir, func() error {
		return write(configDir, f)
	})
}

// Modify loads contexts.json, applies fn and writes the result, all under one
// lock. When fn reports changed=false or returns an error the file is left
// untouched.
func Modify(configDir string, fn func(*File) (changed bool, err error)) error {
	return withLock(context.Background(), configDir, func() error {
		f, err := read(configDir)
		if err != nil {
			return err
		}
		changed, err := fn(f)
		if err != nil || !changed {
			return err
		}
		return write(configDir, f)
	})
}

func withLock(ctx context.Context, configDir string, fn func() error) error {
	path, err := FilePath(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, lockTimeout)
	defer cancel()
	release, err := proclock.New(path + ".lock").Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire contexts lock: %w", err)
	}
	defer release()
	return fn()
}

func read(configDir string) (*File, error) {
	data, err := readConfigFile(configDir, FileName)
	if err != nil {
		return nil, fmt.Errorf("read contexts file: %w", err)
	}
	f := &File{}
	if len(data) == 0 {
		return f, nil
	}
	if err := json.Unmarshal(data, f); err != nil {
		return nil, fmt.Errorf("parse contexts file: %w", err)
	}
	f.Contexts = slices.DeleteFunc(f.Contexts, func(c *Context) bool {
		return c == nil || c.Name == ""
	})
	return f, nil
}

func write(configDir string, f *File) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal contexts: %w", err)
	}
	if err := writeConfigFile(configDir, FileName, data); err != nil {
		return fmt.Errorf("write contexts file: %w", err)
	}
	return nil
}

// Find returns the context named name, or nil.
func (f *File) Find(name string) *Context {
	if f == nil || name == "" {
		return nil
	}
	for _, c := range f.Contexts {
		if c != nil && c.Name == name {
			return c
		}
	}
	return nil
}

// ContextsForIssuer returns every context whose CoreURL is the same login
// server as issuer, ignoring case, a default port and trailing slashes, in
// on-disk order.
func (f *File) ContextsForIssuer(issuer string) []*Context {
	if f == nil {
		return nil
	}
	want := oauthhttp.NormalizeOriginURL(issuer)
	var out []*Context
	for _, c := range f.Contexts {
		if c != nil && oauthhttp.NormalizeOriginURL(c.CoreURL) == want {
			out = append(out, c)
		}
	}
	return out
}

// Names returns the stored context names in on-disk order.
func (f *File) Names() []string {
	if f == nil {
		return nil
	}
	out := make([]string, 0, len(f.Contexts))
	for _, c := range f.Contexts {
		if c != nil && c.Name != "" {
			out = append(out, c.Name)
		}
	}
	return out
}

// Upsert replaces the context with c's name, or appends c. The first context
// added to a file with no current context becomes current.
//
// Unknown fields of a replaced entry carry over to c unless c sets the same
// field, so a binary that doesn't know a field can't drop it by logging in
// again.
func (f *File) Upsert(c *Context) {
	if f == nil || c == nil || c.Name == "" {
		return
	}
	if f.CurrentContext == "" {
		f.CurrentContext = c.Name
	}
	for i, existing := range f.Contexts {
		if existing != nil && existing.Name == c.Name {
			c.inheritExtra(existing)
			f.Contexts[i] = c
			return
		}
	}
	f.Contexts = append(f.Contexts, c)
}

// Delete removes the context named name. Deleting the current context clears
// CurrentContext rather than switching to another login. Bindings to it are
// kept, so Active fails for their repositories instead of acting as another
// login there.
func (f *File) Delete(name string) {
	if f == nil || name == "" {
		return
	}
	if i := slices.IndexFunc(f.Contexts, func(c *Context) bool { return c != nil && c.Name == name }); i >= 0 {
		f.Contexts = slices.Delete(f.Contexts, i, i+1)
	}
	if f.CurrentContext == name {
		f.CurrentContext = ""
	}
}

package contexts

import (
	"errors"
	"fmt"
	"strings"
)

// Bind makes the context named name act on key: the repository it names, or
// every repository under it when it is a host or path prefix. It replaces an
// existing binding for key, and refuses a name that isn't stored.
func (f *File) Bind(key Repo, name string) error {
	if f == nil {
		return errors.New("bind: no contexts file")
	}
	if key.IsZero() {
		return errors.New("bind: no repository")
	}
	name = strings.TrimSpace(name)
	if f.Find(name) == nil {
		return fmt.Errorf("bind %s: no saved login context %q", key, name)
	}
	f.Unbind(key)
	if f.Bindings == nil {
		f.Bindings = map[string]string{}
	}
	f.Bindings[key.String()] = name
	return nil
}

// Unbind removes the binding for exactly key, however its entry is spelled,
// and reports whether there was one. Bindings for prefixes of key, or for
// repositories under it, are kept.
func (f *File) Unbind(key Repo) bool {
	if f == nil || key.IsZero() {
		return false
	}
	removed := false
	for raw := range f.Bindings {
		if k, err := ParseRepo(raw); err == nil && k == key {
			delete(f.Bindings, raw)
			removed = true
		}
	}
	return removed
}

// BindingFor returns the most specific binding that contains repo: its key and
// the context name it binds. ok is false when none does.
//
// It returns a *BindingError rather than guess when any entry can't be read,
// names no context, or disagrees with another spelling of the same key, so a
// hand-edited or newer-format binding is never silently skipped.
func (f *File) BindingFor(repo Repo) (key Repo, name string, ok bool, err error) {
	if f == nil || repo.IsZero() {
		return Repo{}, "", false, nil
	}
	bindings, err := f.parsedBindings()
	if err != nil {
		return Repo{}, "", false, err
	}
	for k, bound := range bindings {
		if k.Contains(repo) && (!ok || k.depth() > key.depth()) {
			key, name, ok = k, bound, true
		}
	}
	return key, name, ok, nil
}

// BindingError is an entry in contexts.json's bindings that BindingFor, and so
// Active, refuses to use.
type BindingError struct {
	// Key is the entry's key as stored.
	Key string
	// Err says what is wrong with it.
	Err error
}

func (e *BindingError) Error() string { return FileName + " binding: " + e.Err.Error() }

func (e *BindingError) Unwrap() error { return e.Err }

func (f *File) parsedBindings() (map[Repo]string, error) {
	out := make(map[Repo]string, len(f.Bindings))
	for raw, bound := range f.Bindings {
		k, err := ParseRepo(raw)
		if err != nil {
			return nil, &BindingError{Key: raw, Err: err}
		}
		bound = strings.TrimSpace(bound)
		if bound == "" {
			return nil, &BindingError{Key: raw, Err: fmt.Errorf("%s names no context", k)}
		}
		if prev, dup := out[k]; dup && prev != bound {
			return nil, &BindingError{Key: raw, Err: fmt.Errorf("%s is bound to both %q and %q", k, prev, bound)}
		}
		out[k] = bound
	}
	return out, nil
}

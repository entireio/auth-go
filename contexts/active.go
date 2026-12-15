package contexts

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// EnvContextVar selects the acting login for one process, the environment
// counterpart to a --context flag. It reaches processes that parse no flags,
// such as a git remote helper run by `ENTIRE_CONTEXT=staging git push`.
const EnvContextVar = "ENTIRE_CONTEXT"

var flagOverride atomic.Pointer[string]

// SetFlagOverride records this process's --context value. It is process-wide
// because one invocation acts as one identity. A blank name clears it.
func SetFlagOverride(name string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		flagOverride.Store(nil)
		return
	}
	flagOverride.Store(&trimmed)
}

// SetFlagOverrideForTest sets the override for one test and restores the
// previous value when it ends. Tests using it must not run in parallel.
func SetFlagOverrideForTest(t interface {
	Helper()
	Cleanup(func())
}, name string,
) {
	t.Helper()
	prev := flagOverride.Load()
	SetFlagOverride(name)
	t.Cleanup(func() { flagOverride.Store(prev) })
}

func requestedContext() (name, source string) {
	if override := flagOverride.Load(); override != nil {
		return *override, "--context"
	}
	if env := strings.TrimSpace(os.Getenv(EnvContextVar)); env != "" {
		return env, "$" + EnvContextVar
	}
	return "", ""
}

// Requested reports whether this invocation named a login explicitly, via
// --context or $ENTIRE_CONTEXT, without reading contexts.json.
func Requested() bool {
	name, _ := requestedContext()
	return name != ""
}

// Selection is the acting login and where the choice came from.
type Selection struct {
	// Context is nil when no login is available: nothing was requested and
	// current_context is unset or names no stored context.
	Context *Context
	// Source is "--context", "$ENTIRE_CONTEXT", or "" for current_context.
	Source string
}

// Explicit reports whether the login was requested for this invocation
// rather than taken from current_context.
func (s Selection) Explicit() bool { return s.Source != "" }

// Active resolves the login this process acts as: the --context override,
// else $ENTIRE_CONTEXT, else current_context.
//
// An explicit request for a context that isn't stored returns an
// *UnknownContextError rather than falling back to current_context, which
// would act as a different identity than the one asked for. No current
// context is not an error: the Selection's Context is nil.
func (f *File) Active() (Selection, error) {
	name, source := requestedContext()
	if source == "" {
		var current string
		if f != nil {
			current = f.CurrentContext
		}
		return Selection{Context: f.Find(current)}, nil
	}
	if c := f.Find(name); c != nil {
		return Selection{Context: c, Source: source}, nil
	}
	return Selection{}, &UnknownContextError{Name: name, Source: source, Available: f.Names()}
}

// UnknownContextError is an explicit selection naming no stored login.
type UnknownContextError struct {
	Name      string
	Source    string
	Available []string
}

func (e *UnknownContextError) Error() string {
	if len(e.Available) == 0 {
		return fmt.Sprintf("%s selected login context %q, but no logins are saved; run `entire login` first", e.Source, e.Name)
	}
	return fmt.Sprintf("%s selected login context %q, which is not saved.\nSaved contexts: %s\nRun `entire auth contexts` to list them.",
		e.Source, e.Name, strings.Join(e.Available, ", "))
}

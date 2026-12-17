package contexts

import (
	"errors"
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

// ErrNoTarget is returned by Active for a Target that wasn't made by ForRepo
// or NoRepo.
var ErrNoTarget = errors.New("contexts: Active needs a target: pass contexts.ForRepo(repo), or contexts.NoRepo() when no repository is involved")

// Target is what Active selects a login for. Its zero value is refused, so
// every caller has to say which repository it acts on, or that it acts on
// none.
type Target struct {
	repo  Repo
	valid bool
}

// ForRepo targets repo, so a binding for it is honoured. repo is the
// repository the operation acts on, which is not necessarily the one in the
// current directory. A zero repo makes a Target Active refuses.
func ForRepo(repo Repo) Target { return Target{repo: repo, valid: !repo.IsZero()} }

// NoRepo targets no repository, for an operation that isn't about one, such
// as reading the account. No binding applies.
func NoRepo() Target { return Target{valid: true} }

// BindingSource is Selection.Source for a login chosen by a binding.
const BindingSource = "binding"

// Selection is the acting login and where the choice came from.
type Selection struct {
	// Context is nil when no login is available: nothing was selected and
	// current_context is unset or names no stored context.
	Context *Context
	// Source is "--context", "$ENTIRE_CONTEXT", BindingSource, or "" for
	// current_context.
	Source string
	// Binding is the key of the binding that chose Context when Source is
	// BindingSource.
	Binding Repo
}

// Explicit reports whether the login was chosen for this invocation or its
// repository, by --context, $ENTIRE_CONTEXT or a binding, rather than taken
// from current_context.
func (s Selection) Explicit() bool { return s.Source != "" }

// FromBinding reports whether a binding chose the login.
func (s Selection) FromBinding() bool { return s.Source == BindingSource }

// Active resolves the login this process acts as for target: the --context
// override, else $ENTIRE_CONTEXT, else the most specific binding containing
// the target repository, else current_context.
//
// A selection naming a context that isn't stored returns an
// *UnknownContextError rather than falling back to current_context, which
// would act as a different identity than the one chosen; so does a binding
// BindingFor can't read. No current context is not an error: the Selection's
// Context is nil. A zero Target returns ErrNoTarget, whatever else is set.
func (f *File) Active(target Target) (Selection, error) {
	if !target.valid {
		return Selection{}, ErrNoTarget
	}
	name, source := requestedContext()
	var binding Repo
	if source == "" {
		key, bound, ok, err := f.BindingFor(target.repo)
		if err != nil {
			return Selection{}, err
		}
		if ok {
			name, source, binding = bound, BindingSource, key
		}
	}
	if source == "" {
		var current string
		if f != nil {
			current = f.CurrentContext
		}
		return Selection{Context: f.Find(current)}, nil
	}
	if c := f.Find(name); c != nil {
		return Selection{Context: c, Source: source, Binding: binding}, nil
	}
	return Selection{}, &UnknownContextError{Name: name, Source: source, Binding: binding, Available: f.Names()}
}

// UnknownContextError is a selection naming no stored login.
type UnknownContextError struct {
	Name   string
	Source string
	// Binding is the binding's key when Source is BindingSource.
	Binding   Repo
	Available []string
}

func (e *UnknownContextError) Error() string {
	source := e.Source
	if e.Source == BindingSource {
		source = "the binding for " + e.Binding.String()
	}
	if len(e.Available) == 0 {
		return fmt.Sprintf("%s selected login context %q, but no logins are saved; run `entire login` first", source, e.Name)
	}
	msg := fmt.Sprintf("%s selected login context %q, which is not saved.\nSaved contexts: %s\nRun `entire auth contexts` to list them.",
		source, e.Name, strings.Join(e.Available, ", "))
	if e.Source == BindingSource {
		msg += fmt.Sprintf("\nBind %s to one of them, or remove that binding.", e.Binding)
	}
	return msg
}

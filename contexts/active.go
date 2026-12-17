package contexts

import (
	"fmt"
	"os"
	"strings"
	"sync"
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
// --context or $ENTIRE_CONTEXT, without reading contexts.json. A repo binding
// doesn't count, and checking never runs the binding lookup.
func Requested() bool {
	name, _ := requestedContext()
	return name != ""
}

// RepoBindingKey is the git config key that binds a repository to a login
// context by name.
const RepoBindingKey = "entire.context"

// RepoBinding is the value of RepoBindingKey in effect for the current
// repository and where git found it.
type RepoBinding struct {
	// Name is the bound context name. A blank or whitespace-only Name is no
	// binding, so setting the key empty in a repository cancels a value
	// inherited from an included or global config file.
	Name string
	// Origin is where the value came from, as `git config --show-origin`
	// prints it, e.g. "file:.git/config" or "command line:".
	Origin string
}

type repoBindingState struct {
	lookup  func() (RepoBinding, error)
	once    sync.Once
	binding RepoBinding
	err     error
}

func (s *repoBindingState) resolve() (RepoBinding, error) {
	s.once.Do(func() {
		s.binding, s.err = s.lookup()
		s.binding.Name = strings.TrimSpace(s.binding.Name)
	})
	return s.binding, s.err
}

var repoBinding atomic.Pointer[repoBindingState]

// SetRepoBindingLookup installs the function Active uses to read the current
// repository's RepoBindingKey. It should return a zero RepoBinding and a nil
// error when the key is unset or the process is outside a repository.
//
// Active calls it at most once per installation, and only when neither
// --context nor $ENTIRE_CONTEXT names a login; the result, error included,
// is kept for the rest of the process. Installing again discards it, and a
// nil lookup means no binding.
func SetRepoBindingLookup(lookup func() (RepoBinding, error)) {
	if lookup == nil {
		repoBinding.Store(nil)
		return
	}
	repoBinding.Store(&repoBindingState{lookup: lookup})
}

// SetRepoBindingLookupForTest installs lookup for one test and restores the
// previous one when it ends. Tests using it must not run in parallel.
func SetRepoBindingLookupForTest(t interface {
	Helper()
	Cleanup(func())
}, lookup func() (RepoBinding, error),
) {
	t.Helper()
	prev := repoBinding.Load()
	SetRepoBindingLookup(lookup)
	t.Cleanup(func() { repoBinding.Store(prev) })
}

func boundContext() (RepoBinding, error) {
	state := repoBinding.Load()
	if state == nil {
		return RepoBinding{}, nil
	}
	return state.resolve()
}

// Selection is the acting login and where the choice came from.
type Selection struct {
	// Context is nil when no login is available: nothing was selected and
	// current_context is unset or names no stored context.
	Context *Context
	// Source is "--context", "$ENTIRE_CONTEXT", RepoBindingKey, or "" for
	// current_context.
	Source string
	// Origin is the RepoBinding's Origin when Source is RepoBindingKey.
	Origin string
}

// Explicit reports whether the login was chosen for this invocation or
// repository, by --context, $ENTIRE_CONTEXT or RepoBindingKey, rather than
// taken from current_context.
func (s Selection) Explicit() bool { return s.Source != "" }

// FromRepo reports whether the login came from the repository's
// RepoBindingKey.
func (s Selection) FromRepo() bool { return s.Source == RepoBindingKey }

// Active resolves the login this process acts as: the --context override,
// else $ENTIRE_CONTEXT, else the repository's RepoBindingKey, else
// current_context.
//
// An explicit selection of a context that isn't stored returns an
// *UnknownContextError rather than falling back to current_context, which
// would act as a different identity than the one chosen. So does an error
// from the repo binding lookup, wrapped. No current context is not an error:
// the Selection's Context is nil.
func (f *File) Active() (Selection, error) {
	name, source := requestedContext()
	var origin string
	if source == "" {
		b, err := boundContext()
		if err != nil {
			return Selection{}, fmt.Errorf("read %s: %w", RepoBindingKey, err)
		}
		if b.Name != "" {
			name, source, origin = b.Name, RepoBindingKey, b.Origin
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
		return Selection{Context: c, Source: source, Origin: origin}, nil
	}
	return Selection{}, &UnknownContextError{Name: name, Source: source, Origin: origin, Available: f.Names()}
}

// UnknownContextError is an explicit selection naming no stored login.
type UnknownContextError struct {
	Name   string
	Source string
	// Origin is set when Source is RepoBindingKey; see RepoBinding.
	Origin    string
	Available []string
}

func (e *UnknownContextError) Error() string {
	source := e.Source
	if e.Origin != "" {
		source = fmt.Sprintf("%s (%s)", e.Source, e.Origin)
	}
	fromRepo := e.Source == RepoBindingKey
	if len(e.Available) == 0 {
		msg := fmt.Sprintf("%s selected login context %q, but no logins are saved; run `entire login` first", source, e.Name)
		if fromRepo {
			msg += ", or remove the binding with `entire auth switch --this-repo --unset`"
		}
		return msg
	}
	msg := fmt.Sprintf("%s selected login context %q, which is not saved.\nSaved contexts: %s\nRun `entire auth contexts` to list them.",
		source, e.Name, strings.Join(e.Available, ", "))
	if fromRepo {
		msg += "\nBind another login with `entire auth switch <name> --this-repo`, or remove the binding with `entire auth switch --this-repo --unset`."
	}
	return msg
}

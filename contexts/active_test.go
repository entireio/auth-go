package contexts_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/entireio/auth-go/contexts"
)

const (
	ctxProd    = "prod"
	ctxStaging = "staging"
)

func storeFile() *contexts.File {
	return &contexts.File{
		CurrentContext: ctxProd,
		Contexts: []*contexts.Context{
			{Name: ctxProd, CoreURL: "https://core.example", Sub: "acct-1", KeychainService: "kc:prod"},
			{Name: ctxStaging, CoreURL: "https://staging.example", Sub: "acct-1", KeychainService: "kc:staging"},
		},
	}
}

// These tests change the process-wide override and environment, so none of
// them run in parallel.
func TestActive_Precedence(t *testing.T) {
	for _, tc := range []struct {
		name, flag, env  string
		current          string
		wantName         string
		wantSource       string
		wantRequested    bool
		wantNilSelection bool
	}{
		{name: "current_context when nothing requested", current: ctxProd, wantName: ctxProd},
		{name: "env overrides current_context", env: ctxStaging, current: ctxProd, wantName: ctxStaging, wantSource: "$ENTIRE_CONTEXT", wantRequested: true},
		{name: "flag beats env", flag: ctxProd, env: ctxStaging, current: ctxStaging, wantName: ctxProd, wantSource: "--context", wantRequested: true},
		{name: "blank env falls through", env: "   ", current: ctxProd, wantName: ctxProd},
		{name: "blank flag falls through to env", flag: "  ", env: ctxStaging, current: ctxProd, wantName: ctxStaging, wantSource: "$ENTIRE_CONTEXT", wantRequested: true},
		{name: "trimmed flag", flag: " staging ", current: ctxProd, wantName: ctxStaging, wantSource: "--context", wantRequested: true},
		{name: "no current_context is not an error", wantNilSelection: true},
		{name: "dangling current_context is not an error", current: "gone", wantNilSelection: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contexts.SetFlagOverrideForTest(t, tc.flag)
			t.Setenv(contexts.EnvContextVar, tc.env)
			f := storeFile()
			f.CurrentContext = tc.current

			if got := contexts.Requested(); got != tc.wantRequested {
				t.Errorf("Requested = %v, want %v", got, tc.wantRequested)
			}
			sel, err := f.Active()
			if err != nil {
				t.Fatalf("Active: %v", err)
			}
			if tc.wantNilSelection {
				if sel.Context != nil {
					t.Fatalf("Active = %q, want no context", sel.Context.Name)
				}
				return
			}
			if sel.Context == nil || sel.Context.Name != tc.wantName {
				t.Fatalf("Active = %+v, want %q", sel.Context, tc.wantName)
			}
			if sel.Source != tc.wantSource || sel.Explicit() != (tc.wantSource != "") {
				t.Errorf("Source = %q Explicit = %v, want %q", sel.Source, sel.Explicit(), tc.wantSource)
			}
		})
	}
}

func TestActive_UnknownExplicitSelectionErrors(t *testing.T) {
	for _, tc := range []struct {
		name, flag, env string
		file            *contexts.File
		wantSource      string
		wantInMessage   []string
	}{
		{name: "unknown flag", flag: "typo", file: storeFile(), wantSource: "--context", wantInMessage: []string{"typo", ctxProd, ctxStaging}},
		{name: "unknown env", env: "typo", file: storeFile(), wantSource: "$ENTIRE_CONTEXT", wantInMessage: []string{"typo", ctxProd}},
		{name: "nothing saved", flag: "typo", file: &contexts.File{}, wantSource: "--context", wantInMessage: []string{"no logins are saved"}},
		{name: "nil file", flag: "typo", wantSource: "--context", wantInMessage: []string{"no logins are saved"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contexts.SetFlagOverrideForTest(t, tc.flag)
			t.Setenv(contexts.EnvContextVar, tc.env)

			sel, err := tc.file.Active()
			var unknown *contexts.UnknownContextError
			if !errors.As(err, &unknown) {
				t.Fatalf("Active = %+v, %v; want *UnknownContextError", sel, err)
			}
			if unknown.Name != "typo" || unknown.Source != tc.wantSource {
				t.Errorf("Name = %q Source = %q, want typo from %q", unknown.Name, unknown.Source, tc.wantSource)
			}
			for _, want := range tc.wantInMessage {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("message %q should mention %q", err.Error(), want)
				}
			}
			if strings.Contains(err.Error(), "--this-repo") {
				t.Errorf("message %q should not suggest the repo binding fix", err.Error())
			}
		})
	}
}

type bindingLookup struct {
	binding contexts.RepoBinding
	err     error
	calls   int
}

func (l *bindingLookup) lookup() (contexts.RepoBinding, error) {
	l.calls++
	return l.binding, l.err
}

const repoOrigin = "file:.git/config"

func TestActive_RepoBindingPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, flag, env, binding string
		wantName                 string
		wantSource               string
		wantRequested            bool
		wantLookups              int
	}{
		{name: "binding overrides current_context", binding: ctxStaging, wantName: ctxStaging, wantSource: contexts.RepoBindingKey, wantLookups: 1},
		{name: "env beats binding", env: ctxStaging, binding: "typo", wantName: ctxStaging, wantSource: "$ENTIRE_CONTEXT", wantRequested: true},
		{name: "flag beats binding", flag: ctxStaging, binding: "typo", wantName: ctxStaging, wantSource: "--context", wantRequested: true},
		{name: "blank binding falls through", binding: "  \t", wantName: ctxProd, wantLookups: 1},
		{name: "trimmed binding", binding: " staging\n", wantName: ctxStaging, wantSource: contexts.RepoBindingKey, wantLookups: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contexts.SetFlagOverrideForTest(t, tc.flag)
			t.Setenv(contexts.EnvContextVar, tc.env)
			l := &bindingLookup{binding: contexts.RepoBinding{Name: tc.binding, Origin: repoOrigin}}
			contexts.SetRepoBindingLookupForTest(t, l.lookup)

			if got := contexts.Requested(); got != tc.wantRequested {
				t.Errorf("Requested = %v, want %v", got, tc.wantRequested)
			}
			if l.calls != 0 {
				t.Errorf("Requested ran the binding lookup %d times", l.calls)
			}
			sel, err := storeFile().Active()
			if err != nil {
				t.Fatalf("Active: %v", err)
			}
			if sel.Context == nil || sel.Context.Name != tc.wantName {
				t.Fatalf("Active = %+v, want %q", sel.Context, tc.wantName)
			}
			fromRepo := tc.wantSource == contexts.RepoBindingKey
			if sel.Source != tc.wantSource || sel.Explicit() != (tc.wantSource != "") || sel.FromRepo() != fromRepo {
				t.Errorf("Source = %q Explicit = %v FromRepo = %v, want %q", sel.Source, sel.Explicit(), sel.FromRepo(), tc.wantSource)
			}
			wantOrigin := ""
			if fromRepo {
				wantOrigin = repoOrigin
			}
			if sel.Origin != wantOrigin {
				t.Errorf("Origin = %q, want %q", sel.Origin, wantOrigin)
			}
			if l.calls != tc.wantLookups {
				t.Errorf("lookup ran %d times, want %d", l.calls, tc.wantLookups)
			}
		})
	}
}

func TestActive_RepoBindingLookupIsMemoized(t *testing.T) {
	contexts.SetFlagOverrideForTest(t, "")
	t.Setenv(contexts.EnvContextVar, "")
	first := &bindingLookup{binding: contexts.RepoBinding{Name: ctxStaging, Origin: repoOrigin}}
	contexts.SetRepoBindingLookupForTest(t, first.lookup)

	for range 3 {
		if sel, err := storeFile().Active(); err != nil || sel.Context.Name != ctxStaging {
			t.Fatalf("Active = %+v, %v; want %q", sel, err, ctxStaging)
		}
	}
	if first.calls != 1 {
		t.Errorf("lookup ran %d times, want 1", first.calls)
	}

	second := &bindingLookup{}
	contexts.SetRepoBindingLookup(second.lookup)
	if sel, err := storeFile().Active(); err != nil || sel.Context.Name != ctxProd || sel.Explicit() {
		t.Fatalf("Active after reinstall = %+v, %v; want current_context %q", sel, err, ctxProd)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Errorf("lookups ran %d and %d times, want 1 and 1", first.calls, second.calls)
	}

	contexts.SetRepoBindingLookup(nil)
	if sel, err := storeFile().Active(); err != nil || sel.Context.Name != ctxProd {
		t.Fatalf("Active with no lookup = %+v, %v; want %q", sel, err, ctxProd)
	}
}

func TestActive_RepoBindingLookupErrorFailsClosed(t *testing.T) {
	contexts.SetFlagOverrideForTest(t, "")
	t.Setenv(contexts.EnvContextVar, "")
	errBroken := errors.New("bad config line 3")
	l := &bindingLookup{binding: contexts.RepoBinding{Name: ctxStaging}, err: errBroken}
	contexts.SetRepoBindingLookupForTest(t, l.lookup)

	for range 2 {
		sel, err := storeFile().Active()
		if !errors.Is(err, errBroken) {
			t.Fatalf("Active = %+v, %v; want %v", sel, err, errBroken)
		}
		if sel.Context != nil {
			t.Errorf("Active fell back to %q", sel.Context.Name)
		}
		if !strings.Contains(err.Error(), contexts.RepoBindingKey) {
			t.Errorf("error %q should name %s", err, contexts.RepoBindingKey)
		}
	}
	if l.calls != 1 {
		t.Errorf("lookup ran %d times, want 1", l.calls)
	}

	t.Setenv(contexts.EnvContextVar, ctxStaging)
	if sel, err := storeFile().Active(); err != nil || sel.Context.Name != ctxStaging {
		t.Fatalf("Active with $ENTIRE_CONTEXT = %+v, %v; want %q", sel, err, ctxStaging)
	}
}

func TestActive_RepoBindingLookupPanicDoesNotFallBack(t *testing.T) {
	contexts.SetFlagOverrideForTest(t, "")
	t.Setenv(contexts.EnvContextVar, "")
	calls := 0
	contexts.SetRepoBindingLookupForTest(t, func() (contexts.RepoBinding, error) {
		calls++
		panic("lookup broke")
	})

	for i := range 2 {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Active call %d did not panic", i+1)
				}
			}()
			sel, err := storeFile().Active()
			t.Errorf("Active call %d = %+v, %v; want a panic", i+1, sel, err)
		}()
	}
	if calls != 1 {
		t.Errorf("lookup ran %d times, want 1", calls)
	}
}

func TestActive_UnknownRepoBindingErrors(t *testing.T) {
	contexts.SetFlagOverrideForTest(t, "")
	t.Setenv(contexts.EnvContextVar, "")
	for _, tc := range []struct {
		name        string
		file        *contexts.File
		wantMessage string
	}{
		{
			name: "logins saved",
			file: storeFile(),
			wantMessage: "entire.context (file:/x/.git/config) selected login context \"typo\", which is not saved.\n" +
				"Saved contexts: prod, staging\n" +
				"Run `entire auth contexts` to list them.\n" +
				"Bind another login with `entire auth switch <name> --this-repo`, or remove the binding with `entire auth switch --this-repo --unset`.",
		},
		{
			name: "nothing saved",
			file: &contexts.File{},
			wantMessage: "entire.context (file:/x/.git/config) selected login context \"typo\", but no logins are saved; " +
				"run `entire login` first, or remove the binding with `entire auth switch --this-repo --unset`",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &bindingLookup{binding: contexts.RepoBinding{Name: "typo", Origin: "file:/x/.git/config"}}
			contexts.SetRepoBindingLookupForTest(t, l.lookup)

			sel, err := tc.file.Active()
			var unknown *contexts.UnknownContextError
			if !errors.As(err, &unknown) {
				t.Fatalf("Active = %+v, %v; want *UnknownContextError", sel, err)
			}
			if unknown.Name != "typo" || unknown.Source != contexts.RepoBindingKey || unknown.Origin != "file:/x/.git/config" {
				t.Errorf("UnknownContextError = %+v", unknown)
			}
			if err.Error() != tc.wantMessage {
				t.Errorf("message:\n%s\nwant:\n%s", err.Error(), tc.wantMessage)
			}
		})
	}
}

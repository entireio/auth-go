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
			sel, err := f.Active(contexts.NoRepo())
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

			sel, err := tc.file.Active(contexts.NoRepo())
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
		})
	}
}

// Active refuses a Target nobody chose, even when --context would decide the
// login anyway, so a caller that forgets to say which repository it acts on
// fails every time rather than only in a bound repository.
func TestActive_RequiresTarget(t *testing.T) {
	for _, flag := range []string{"", ctxStaging} {
		contexts.SetFlagOverrideForTest(t, flag)
		t.Setenv(contexts.EnvContextVar, "")
		for name, target := range map[string]contexts.Target{
			"zero Target":          {},
			"ForRepo of zero Repo": contexts.ForRepo(contexts.Repo{}),
		} {
			sel, err := storeFile().Active(target)
			if !errors.Is(err, contexts.ErrNoTarget) {
				t.Errorf("%s with --context %q: Active = %+v, %v; want ErrNoTarget", name, flag, sel, err)
			}
		}
	}
}

const (
	repoWork     = "entire://aws-us-east-2.entire.io/gh/acme/work.git"
	repoPersonal = "entire://aws-us-east-2.entire.io/gh/private/foo"
	repoUber     = "entire://uber.entire.io/et/system/component"
	repoInfosys  = "entire://infosys.entire.io/et/system/component"
)

func boundStore() *contexts.File {
	f := storeFile()
	f.Contexts = append(f.Contexts,
		&contexts.Context{Name: "uber", CoreURL: "https://auth.uber.entire.io", Sub: "acct-2", KeychainService: "kc:uber"},
		&contexts.Context{Name: "infosys", CoreURL: "https://auth.infosys.entire.io", Sub: "acct-3", KeychainService: "kc:infosys"},
	)
	f.Bindings = map[string]string{
		"aws-us-east-2.entire.io/gh/acme": ctxStaging,
		"uber.entire.io":                  "uber",
		"infosys.entire.io/et/system":     "infosys",
	}
	return f
}

func TestActive_BindingPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, flag, env string
		repo            string
		wantName        string
		wantSource      string
		wantBinding     string
	}{
		{name: "binding beats current_context", repo: repoWork, wantName: ctxStaging, wantSource: contexts.BindingSource, wantBinding: "aws-us-east-2.entire.io/gh/acme"},
		{name: "unbound repo uses current_context", repo: repoPersonal, wantName: ctxProd},
		{name: "no repo ignores bindings", wantName: ctxProd},
		{name: "same path on another cluster", repo: repoUber, wantName: "uber", wantSource: contexts.BindingSource, wantBinding: "uber.entire.io"},
		{name: "same path on a third cluster", repo: repoInfosys, wantName: "infosys", wantSource: contexts.BindingSource, wantBinding: "infosys.entire.io/et/system"},
		{name: "env beats binding", env: ctxProd, repo: repoWork, wantName: ctxProd, wantSource: "$ENTIRE_CONTEXT"},
		{name: "flag beats binding", flag: ctxProd, repo: repoWork, wantName: ctxProd, wantSource: "--context"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contexts.SetFlagOverrideForTest(t, tc.flag)
			t.Setenv(contexts.EnvContextVar, tc.env)
			target := contexts.NoRepo()
			if tc.repo != "" {
				target = contexts.ForRepo(mustRepo(t, tc.repo))
			}

			sel, err := boundStore().Active(target)
			if err != nil {
				t.Fatalf("Active: %v", err)
			}
			if sel.Context == nil || sel.Context.Name != tc.wantName {
				t.Fatalf("Active = %+v, want %q", sel.Context, tc.wantName)
			}
			fromBinding := tc.wantSource == contexts.BindingSource
			if sel.Source != tc.wantSource || sel.Explicit() != (tc.wantSource != "") || sel.FromBinding() != fromBinding {
				t.Errorf("Source = %q Explicit = %v FromBinding = %v, want %q", sel.Source, sel.Explicit(), sel.FromBinding(), tc.wantSource)
			}
			if got := sel.Binding.String(); got != tc.wantBinding {
				t.Errorf("Binding = %q, want %q", got, tc.wantBinding)
			}
		})
	}
}

func TestActive_UnreadableBindingFailsClosed(t *testing.T) {
	contexts.SetFlagOverrideForTest(t, "")
	t.Setenv(contexts.EnvContextVar, "")
	f := boundStore()
	f.Bindings["gh/private"] = ctxProd

	sel, err := f.Active(contexts.ForRepo(mustRepo(t, repoPersonal)))
	var bindingErr *contexts.BindingError
	if !errors.As(err, &bindingErr) || bindingErr.Key != "gh/private" || sel.Context != nil {
		t.Fatalf("Active = %+v, %v; want a *BindingError for gh/private and no login", sel, err)
	}
	if sel, err := f.Active(contexts.NoRepo()); err != nil || sel.Context.Name != ctxProd {
		t.Errorf("Active(NoRepo) = %+v, %v; want %q", sel, err, ctxProd)
	}
	t.Setenv(contexts.EnvContextVar, ctxStaging)
	if sel, err := f.Active(contexts.ForRepo(mustRepo(t, repoPersonal))); err != nil || sel.Context.Name != ctxStaging {
		t.Errorf("Active with $ENTIRE_CONTEXT = %+v, %v; want %q", sel, err, ctxStaging)
	}
}

func TestActive_UnknownBoundContextErrors(t *testing.T) {
	contexts.SetFlagOverrideForTest(t, "")
	t.Setenv(contexts.EnvContextVar, "")
	bindings := map[string]string{"aws-us-east-2.entire.io/gh/acme": "gone"}
	for _, tc := range []struct {
		name        string
		file        *contexts.File
		wantMessage string
	}{
		{
			name: "logins saved",
			file: &contexts.File{CurrentContext: ctxProd, Contexts: storeFile().Contexts, Bindings: bindings},
			wantMessage: "the binding for aws-us-east-2.entire.io/gh/acme selected login context \"gone\", which is not saved.\n" +
				"Saved contexts: prod, staging\n" +
				"Run `entire auth contexts` to list them.\n" +
				"Bind aws-us-east-2.entire.io/gh/acme to one of them, or remove that binding.",
		},
		{
			name:        "nothing saved",
			file:        &contexts.File{Bindings: bindings},
			wantMessage: "the binding for aws-us-east-2.entire.io/gh/acme selected login context \"gone\", but no logins are saved; run `entire login` first",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sel, err := tc.file.Active(contexts.ForRepo(mustRepo(t, repoWork)))
			var unknown *contexts.UnknownContextError
			if !errors.As(err, &unknown) {
				t.Fatalf("Active = %+v, %v; want *UnknownContextError", sel, err)
			}
			if unknown.Name != "gone" || unknown.Source != contexts.BindingSource || unknown.Binding.String() != "aws-us-east-2.entire.io/gh/acme" {
				t.Errorf("UnknownContextError = %+v", unknown)
			}
			if err.Error() != tc.wantMessage {
				t.Errorf("message:\n%s\nwant:\n%s", err.Error(), tc.wantMessage)
			}
		})
	}
}

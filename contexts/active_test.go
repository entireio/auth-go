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
			{Name: ctxProd, CoreURL: "https://core.example", ProviderID: "github:1", KeychainService: "kc:prod"},
			{Name: ctxStaging, CoreURL: "https://staging.example", ProviderID: "github:1", KeychainService: "kc:staging"},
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
		})
	}
}

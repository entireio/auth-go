package contexts_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/entireio/auth-go/contexts"
)

func TestBindingFor_MostSpecificWins(t *testing.T) {
	t.Parallel()
	f := &contexts.File{Bindings: map[string]string{
		"aws-us-east-2.entire.io/gh/acme":     "work",
		"aws-us-east-2.entire.io/gh/acme/oss": "personal",
		"uber.entire.io":                      "uber",
		"infosys.entire.io/et/system":         "infosys",
		"infosys.entire.io/et/system/qa":      "infosys-qa",
	}}
	for _, tc := range []struct{ repo, wantKey, wantName string }{
		{"entire://aws-us-east-2.entire.io/gh/acme/work.git", "aws-us-east-2.entire.io/gh/acme", "work"},
		{"entire://aws-us-east-2.entire.io/gh/acme/oss", "aws-us-east-2.entire.io/gh/acme/oss", "personal"},
		{"aws-us-east-2.entire.io/gh/acme/oss-tools", "aws-us-east-2.entire.io/gh/acme", "work"},
		{"entire://uber.entire.io/et/system/component", "uber.entire.io", "uber"},
		{"entire://infosys.entire.io/et/system/component", "infosys.entire.io/et/system", "infosys"},
		{"entire://infosys.entire.io/et/system/qa", "infosys.entire.io/et/system/qa", "infosys-qa"},
		{"aws-us-east-2.entire.io/gh/private/foo", "", ""},
		{"entire://other.entire.io/et/system/component", "", ""},
		{"entire://aws-eu-central-1.entire.io/gh/acme/work", "", ""},
	} {
		// Map iteration order varies, so repeat to catch an order-dependent pick.
		for range 20 {
			key, name, ok, err := f.BindingFor(mustRepo(t, tc.repo))
			if err != nil {
				t.Fatalf("BindingFor(%s): %v", tc.repo, err)
			}
			if ok != (tc.wantName != "") || name != tc.wantName || (ok && key.String() != tc.wantKey) {
				t.Fatalf("BindingFor(%s) = %q, %q, %v; want %q, %q", tc.repo, key, name, ok, tc.wantKey, tc.wantName)
			}
		}
	}
}

func TestBindingFor_FailsClosed(t *testing.T) {
	t.Parallel()
	repo := mustRepo(t, "aws-us-east-2.entire.io/gh/acme/work")
	for _, tc := range []struct {
		name     string
		bindings map[string]string
		wantErr  string
	}{
		{"unreadable key", map[string]string{"gh/acme": "work"}, `"gh"`},
		{"unrelated unreadable key", map[string]string{"aws-us-east-2.entire.io/gh/acme": "work", "gh/private": "personal"}, `"gh"`},
		{"blank context", map[string]string{"aws-us-east-2.entire.io/gh/acme": " "}, "names no context"},
		{"conflicting spellings", map[string]string{"aws-us-east-2.entire.io/gh/acme": "work", "AWS-US-East-2.Entire.io/GH/Acme/": "personal"}, "bound to both"},
		{"conflict under a more specific match", map[string]string{"aws-us-east-2.entire.io/gh/acme": "work", "AWS-US-East-2.Entire.io/GH/Acme/": "personal", "aws-us-east-2.entire.io/gh/acme/work": "work"}, "bound to both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &contexts.File{Bindings: tc.bindings}
			for range 20 {
				_, name, ok, err := f.BindingFor(repo)
				var bindingErr *contexts.BindingError
				if !errors.As(err, &bindingErr) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("BindingFor = %q, %v, %v; want a *BindingError mentioning %s", name, ok, err, tc.wantErr)
				}
				if _, listed := tc.bindings[bindingErr.Key]; !listed {
					t.Fatalf("BindingError.Key = %q, want one of the stored keys", bindingErr.Key)
				}
			}
		})
	}

	agree := &contexts.File{Bindings: map[string]string{"aws-us-east-2.entire.io/gh/acme": "work", "AWS-US-East-2.Entire.io/GH/Acme/": "work"}}
	if _, name, ok, err := agree.BindingFor(repo); err != nil || !ok || name != "work" {
		t.Errorf("BindingFor with agreeing spellings = %q, %v, %v; want work", name, ok, err)
	}
}

func TestBind(t *testing.T) {
	t.Parallel()
	f := storeFile()
	acme := mustRepo(t, "aws-us-east-2.entire.io/gh/acme")
	f.Bindings = map[string]string{"AWS-US-East-2.Entire.io/GH/Acme.git": ctxProd, "aws-us-east-2.entire.io/gh/acme/oss": ctxProd}

	if err := f.Bind(acme, "typo"); err == nil {
		t.Fatal("Bind to an unsaved context succeeded")
	}
	if err := f.Bind(contexts.Repo{}, ctxStaging); err == nil {
		t.Fatal("Bind of the zero Repo succeeded")
	}
	if err := f.Bind(acme, ctxStaging); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	want := map[string]string{"aws-us-east-2.entire.io/gh/acme": ctxStaging, "aws-us-east-2.entire.io/gh/acme/oss": ctxProd}
	if len(f.Bindings) != len(want) || f.Bindings["aws-us-east-2.entire.io/gh/acme"] != ctxStaging || f.Bindings["aws-us-east-2.entire.io/gh/acme/oss"] != ctxProd {
		t.Fatalf("Bindings = %v, want %v", f.Bindings, want)
	}

	if !f.Unbind(acme) {
		t.Fatal("Unbind reported no binding")
	}
	if f.Unbind(acme) {
		t.Error("second Unbind reported a binding")
	}
	if len(f.Bindings) != 1 || f.Bindings["aws-us-east-2.entire.io/gh/acme/oss"] != ctxProd {
		t.Errorf("Bindings after Unbind = %v, want only aws-us-east-2.entire.io/gh/acme/oss", f.Bindings)
	}
}

func TestBindings_SurviveSaveAndLoad(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := storeFile()
	if err := f.Bind(mustRepo(t, "entire://uber.entire.io/et/system"), ctxStaging); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := contexts.Save(dir, f); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	key, name, ok, err := loaded.BindingFor(mustRepo(t, "entire://uber.entire.io/et/system/component"))
	if err != nil || !ok || name != ctxStaging || key.String() != "uber.entire.io/et/system" {
		t.Errorf("BindingFor after reload = %q, %q, %v, %v", key, name, ok, err)
	}
}

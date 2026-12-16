package contexts_test

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/entireio/auth-go/contexts"
)

const fileWithUnknownFields = `{
  "current_context": "us",
  "cluster_contexts": {"git.example": "us"},
  "future_top": [1, {"nested": true}],
  "contexts": [
    {"name": "us", "core_url": "https://us.example", "handle": "paul", "keychain_service": "kc:us", "region_hint": "acct-1", "future": {"x": 1}},
    {"name": "eu", "core_url": "https://eu.example", "handle": "paul", "keychain_service": "kc:eu"}
  ]
}`

func TestUnknownFields_SurviveLoadModifySave(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*contexts.File)
		check  func(t *testing.T, doc map[string]any)
	}{
		{
			name:   "switch current",
			mutate: func(f *contexts.File) { f.CurrentContext = "eu" },
			check: func(t *testing.T, doc map[string]any) {
				t.Helper()
				wantField(t, doc, "current_context", "eu")
				wantField(t, contextByName(t, doc, "us"), "region_hint", "acct-1")
			},
		},
		{
			name:   "edit a known field in place",
			mutate: func(f *contexts.File) { f.Find("us").KeychainService = "kc:renamed" },
			check: func(t *testing.T, doc map[string]any) {
				t.Helper()
				us := contextByName(t, doc, "us")
				wantField(t, us, "keychain_service", "kc:renamed")
				wantField(t, us, "handle", "paul")
				wantField(t, us, "region_hint", "acct-1")
				wantField(t, us, "future", map[string]any{"x": float64(1)})
			},
		},
		{
			name: "re-login replaces the entry",
			mutate: func(f *contexts.File) {
				f.Upsert(&contexts.Context{Name: "us", CoreURL: "https://us.example", ProviderID: "github:583231", KeychainService: "kc:us2"})
			},
			check: func(t *testing.T, doc map[string]any) {
				t.Helper()
				us := contextByName(t, doc, "us")
				wantField(t, us, "keychain_service", "kc:us2")
				wantField(t, us, "provider_id", "github:583231")
				wantField(t, us, "handle", nil)
				wantField(t, us, "region_hint", "acct-1")
			},
		},
		{
			name:   "delete another context",
			mutate: func(f *contexts.File) { f.Delete("eu") },
			check: func(t *testing.T, doc map[string]any) {
				t.Helper()
				wantField(t, contextByName(t, doc, "us"), "region_hint", "acct-1")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeRaw(t, dir, fileWithUnknownFields)
			if err := contexts.Modify(dir, func(f *contexts.File) (bool, error) {
				tc.mutate(f)
				return true, nil
			}); err != nil {
				t.Fatalf("Modify: %v", err)
			}
			doc := readDoc(t, dir)
			wantField(t, doc, "cluster_contexts", map[string]any{"git.example": "us"})
			wantField(t, doc, "future_top", []any{float64(1), map[string]any{"nested": true}})
			tc.check(t, doc)
		})
	}
}

func TestUnknownFields_RoundTripIsStable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, fileWithUnknownFields)
	touch := func() {
		t.Helper()
		if err := contexts.Modify(dir, func(*contexts.File) (bool, error) { return true, nil }); err != nil {
			t.Fatalf("Modify: %v", err)
		}
	}
	touch()
	first := readRaw(t, filepath.Join(dir, contexts.FileName))
	touch()
	if second := readRaw(t, filepath.Join(dir, contexts.FileName)); second != first {
		t.Errorf("second save differs\nfirst:  %s\nsecond: %s", first, second)
	}
	var want, got any
	if err := json.Unmarshal([]byte(fileWithUnknownFields), &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(first), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("saved document differs from the original\n got: %s\nwant: %s", first, fileWithUnknownFields)
	}
}

func TestUnknownFields_KnownFieldsAreWrittenOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, in, key, want string
	}{
		{"top level differently cased", `{"Current_Context":"a","contexts":[{"name":"a"}]}`, `"current_context"`, `"a"`},
		{"entry differently cased", `{"contexts":[{"name":"a","HANDLE":"paul"}]}`, `"handle"`, `"paul"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var f contexts.File
			if err := json.Unmarshal([]byte(tc.in), &f); err != nil {
				t.Fatal(err)
			}
			out := mustJSON(t, &f)
			lower := strings.ToLower(out)
			if n := strings.Count(lower, strings.ToLower(tc.key)); n != 1 {
				t.Errorf("%s appears %d times in %s, want once", tc.key, n, out)
			}
			if !strings.Contains(out, tc.key+":"+tc.want) {
				t.Errorf("%s missing %s:%s", out, tc.key, tc.want)
			}
		})
	}
}

func TestUnknownFields_UpsertKeepsNewValue(t *testing.T) {
	t.Parallel()
	var old, replacement contexts.Context
	if err := json.Unmarshal([]byte(`{"name":"a","region_hint":"old","only_old":1}`), &old); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"name":"a","region_hint":"new"}`), &replacement); err != nil {
		t.Fatal(err)
	}
	f := &contexts.File{Contexts: []*contexts.Context{&old}}
	f.Upsert(&replacement)

	var doc map[string]any
	if err := json.Unmarshal([]byte(mustJSON(t, f.Find("a"))), &doc); err != nil {
		t.Fatal(err)
	}
	wantField(t, doc, "region_hint", "new")
	wantField(t, doc, "only_old", float64(1))
}

func TestMarshal_WithoutUnknownFieldsMatchesPlainStruct(t *testing.T) {
	t.Parallel()
	f := &contexts.File{Contexts: []*contexts.Context{{Name: "a", CoreURL: "https://a.example", ProviderID: "github:1", KeychainService: "kc"}}}
	const want = `{"contexts":[{"name":"a","core_url":"https://a.example","provider_id":"github:1","keychain_service":"kc"}]}`
	if got := mustJSON(t, f); got != want {
		t.Errorf("Marshal = %s, want %s", got, want)
	}
}

func readDoc(t *testing.T, dir string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(readRaw(t, filepath.Join(dir, contexts.FileName))), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func contextByName(t *testing.T, doc map[string]any, name string) map[string]any {
	t.Helper()
	list, _ := doc["contexts"].([]any)
	for _, item := range list {
		if m, ok := item.(map[string]any); ok && m["name"] == name {
			return m
		}
	}
	t.Fatalf("no context %q in %v", name, doc)
	return nil
}

func wantField(t *testing.T, obj map[string]any, key string, want any) {
	t.Helper()
	if got := obj[key]; !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", key, got, want)
	}
}

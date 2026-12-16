package contexts_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/entireio/auth-go/contexts"
	"github.com/entireio/auth-go/tokenmanager"
)

const testClientID = "entire-cli"

const legacyFile = `{
  "current_context": "gh",
  "contexts": [
    {"name": "gh", "core_url": "https://us.example", "handle": "octocat", "keychain_service": "kc:gh"},
    {"name": "goog", "core_url": "https://au.example", "handle": "google-1018", "keychain_service": "kc:goog"},
    {"name": "gone", "core_url": "https://eu.example", "handle": "ghost", "keychain_service": "kc:gone"},
    {"name": "done", "core_url": "https://us.example", "sub": "acct-2", "keychain_service": "kc:done"}
  ]
}`

var storedSubs = map[string]string{"octocat": "acct-1", "google-1018": "acct-3"}

func subByHandle(c *contexts.Context) (string, error) {
	return storedSubs[c.LegacyHandle], nil
}

func migration(t *testing.T) contexts.HandleMigration {
	t.Helper()
	return contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  t.TempDir(),
		Copy:     subByHandle,
		Retire:   func(*contexts.Context, string) error { return nil },
	}
}

func TestMigrateLegacyHandles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	path := filepath.Join(dir, contexts.FileName)

	var copied, retired []string
	m := migration(t)
	m.Copy = func(c *contexts.Context) (string, error) {
		copied = append(copied, c.Name)
		return subByHandle(c)
	}
	m.Retire = func(c *contexts.Context, legacyHandle string) error {
		raw := readRaw(t, path)
		if c.Sub != "" && !strings.Contains(raw, `"sub": "`+c.Sub+`"`) {
			t.Errorf("Retire(%q) ran before contexts.json named %s:\n%s", c.Name, c.Sub, raw)
		}
		if c.Sub == "" && strings.Contains(raw, `"name": "`+c.Name+`"`) {
			t.Errorf("Retire(%q) ran before contexts.json dropped it:\n%s", c.Name, raw)
		}
		retired = append(retired, c.Name+"="+legacyHandle)
		return nil
	}
	removed, err := contexts.MigrateLegacyHandles(t.Context(), dir, m)
	if err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	if want := []string{"gh", "goog", "gone"}; !slices.Equal(copied, want) {
		t.Errorf("Copy ran for %v, want %v", copied, want)
	}
	if want := []string{"gh=octocat", "goog=google-1018", "gone=ghost"}; !slices.Equal(retired, want) {
		t.Errorf("Retire ran for %v, want %v", retired, want)
	}
	if got := contextNames(removed); !slices.Equal(got, []string{"gone"}) {
		t.Errorf("removed %v, want [gone]", got)
	}

	doc := readDoc(t, dir)
	if got := docNames(doc); !slices.Equal(got, []string{"gh", "goog", "done"}) {
		t.Errorf("contexts.json holds %v, want [gh goog done]", got)
	}
	for name, want := range map[string]map[string]any{
		"gh":   {"sub": "acct-1", "handle": "acct-1"},
		"goog": {"sub": "acct-3", "handle": "acct-3"},
		"done": {"sub": "acct-2", "handle": "acct-2"},
	} {
		c := contextByName(t, doc, name)
		for k, v := range want {
			wantField(t, c, k, v)
		}
	}
}

func TestMigrateLegacyHandles_DuplicatesBothMigrate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, `{"contexts":[
    {"name": "gh", "core_url": "https://us.example", "handle": "octocat", "keychain_service": "kc:us"},
    {"name": "goog", "core_url": "https://us.example", "handle": "google-1018", "keychain_service": "kc:us"}
  ]}`)
	m := migration(t)
	m.Copy = func(*contexts.Context) (string, error) { return "acct-1", nil }
	if _, err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	doc := readDoc(t, dir)
	for _, name := range []string{"gh", "goog"} {
		wantField(t, contextByName(t, doc, name), "sub", "acct-1")
	}
}

func TestMigrateLegacyHandles_MigratesOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	var asked []string
	m := migration(t)
	m.Copy = func(c *contexts.Context) (string, error) {
		asked = append(asked, c.Name)
		return subByHandle(c)
	}
	for range 2 {
		if _, err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
			t.Fatalf("MigrateLegacyHandles: %v", err)
		}
	}
	if want := []string{"gh", "goog", "gone"}; !slices.Equal(asked, want) {
		t.Errorf("Copy ran for %v, want %v: nothing is left for the second run", asked, want)
	}
}

func TestMigrateLegacyHandles_ErrorsSkipOnlyTheirContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	errCopy := errors.New("keychain locked")
	errRetire := errors.New("keychain busy")
	m := migration(t)
	m.Copy = func(c *contexts.Context) (string, error) {
		if c.Name == "gh" {
			return "", errCopy
		}
		return "acct-" + c.Name, nil
	}
	m.Retire = func(*contexts.Context, string) error { return errRetire }
	_, err := contexts.MigrateLegacyHandles(t.Context(), dir, m)
	for _, want := range []error{errCopy, errRetire} {
		if !errors.Is(err, want) {
			t.Errorf("MigrateLegacyHandles = %v, want it to include %v", err, want)
		}
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "gh"), "handle", "octocat")
	wantField(t, contextByName(t, doc, "goog"), "sub", "acct-goog")
	wantField(t, contextByName(t, doc, "gone"), "sub", "acct-gone")
}

func TestMigrateLegacyHandles_FailedCopiesLeaveFileAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	path := filepath.Join(dir, contexts.FileName)
	before := readRaw(t, path)
	errCopy := errors.New("keychain locked")
	m := migration(t)
	m.Copy = func(*contexts.Context) (string, error) { return "", errCopy }
	m.Retire = func(*contexts.Context, string) error { t.Error("Retire called"); return nil }
	removed, err := contexts.MigrateLegacyHandles(t.Context(), dir, m)
	if !errors.Is(err, errCopy) {
		t.Fatalf("MigrateLegacyHandles = %v, want %v", err, errCopy)
	}
	if len(removed) != 0 {
		t.Errorf("removed %v, want none", contextNames(removed))
	}
	if after := readRaw(t, path); after != before {
		t.Errorf("file rewritten\nbefore: %s\nafter:  %s", before, after)
	}
}

func TestMigrateLegacyHandles_RequiresClientIDAndFuncs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		spoil func(*contexts.HandleMigration)
	}{
		{"no client ID", func(m *contexts.HandleMigration) { m.ClientID = "" }},
		{"no Copy", func(m *contexts.HandleMigration) { m.Copy = nil }},
		{"no Retire", func(m *contexts.HandleMigration) { m.Retire = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := migration(t)
			tc.spoil(&m)
			if _, err := contexts.MigrateLegacyHandles(t.Context(), t.TempDir(), m); err == nil {
				t.Fatal("MigrateLegacyHandles = nil error")
			}
		})
	}
}

func TestMigrateLegacyHandles_WaitsForTheRefreshLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	m := migration(t)
	release, err := tokenmanager.AcquireRefreshLock(t.Context(), m.LockDir, testClientID, "https://US.example/")
	if err != nil {
		t.Fatalf("AcquireRefreshLock: %v", err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var asked []string
	m.Copy = func(c *contexts.Context) (string, error) {
		asked = append(asked, c.Name)
		return subByHandle(c)
	}
	_, err = contexts.MigrateLegacyHandles(ctx, dir, m)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("MigrateLegacyHandles = %v, want the us.example lock to time out", err)
	}
	if want := []string{"goog", "gone"}; !slices.Equal(asked, want) {
		t.Errorf("Copy ran for %v, want %v: gh's login server was locked", asked, want)
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "gh"), "handle", "octocat")
	wantField(t, contextByName(t, doc, "goog"), "sub", "acct-3")
}

func TestMigrateLegacyHandles_CallbacksRunWithoutTheFileLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	m := migration(t)
	m.Copy = func(c *contexts.Context) (string, error) {
		if _, err := contexts.Load(dir); err != nil {
			t.Errorf("Load during Copy(%q): %v", c.Name, err)
		}
		return subByHandle(c)
	}
	m.Retire = func(c *contexts.Context, _ string) error {
		if _, err := contexts.Load(dir); err != nil {
			t.Errorf("Load during Retire(%q): %v", c.Name, err)
		}
		return nil
	}
	if _, err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
}

func TestMigrateLegacyHandles_SkipsAContextRemovedDuringCopy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	var retired []string
	m := migration(t)
	m.Copy = func(c *contexts.Context) (string, error) {
		if c.Name == "gh" {
			if err := contexts.Modify(dir, func(f *contexts.File) (bool, error) {
				f.Delete("gh")
				return true, nil
			}); err != nil {
				t.Errorf("Modify: %v", err)
			}
		}
		return subByHandle(c)
	}
	m.Retire = func(c *contexts.Context, _ string) error {
		retired = append(retired, c.Name)
		return nil
	}
	if _, err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	if want := []string{"goog", "gone"}; !slices.Equal(retired, want) {
		t.Errorf("Retire ran for %v, want %v", retired, want)
	}
	doc := readDoc(t, dir)
	if got := docNames(doc); !slices.Equal(got, []string{"goog", "done"}) {
		t.Errorf("contexts.json holds %v, want [goog done]", got)
	}
	wantField(t, contextByName(t, doc, "goog"), "sub", "acct-3")
}

func TestMigrateLegacyHandles_RecordsACopyThatOutlastsCtx(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := migration(t)
	m.Copy = func(c *contexts.Context) (string, error) {
		cancel()
		return subByHandle(c)
	}
	if _, err := contexts.MigrateLegacyHandles(ctx, dir, m); err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	wantField(t, contextByName(t, readDoc(t, dir), "gh"), "sub", "acct-1")
}

func TestMigrateLegacyHandles_KeepsEntriesAHandleSharesWithItsSub(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, `{"contexts":[
    {"name": "same", "core_url": "https://us.example", "handle": "acct-1", "keychain_service": "kc:us"}
  ]}`)
	m := migration(t)
	m.Copy = func(*contexts.Context) (string, error) { return "acct-1", nil }
	m.Retire = func(*contexts.Context, string) error { t.Error("Retire called"); return nil }
	if _, err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	c := contextByName(t, readDoc(t, dir), "same")
	wantField(t, c, "sub", "acct-1")
	wantField(t, c, "handle", "acct-1")
}

func TestMigrateLegacyHandles_RemovingTheCurrentContextClearsIt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, `{"current_context":"gone","contexts":[
    {"name": "gone", "core_url": "https://us.example", "handle": "ghost", "keychain_service": "kc:us"}
  ]}`)
	m := migration(t)
	removed, err := contexts.MigrateLegacyHandles(t.Context(), dir, m)
	if err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	if got := contextNames(removed); !slices.Equal(got, []string{"gone"}) {
		t.Errorf("removed %v, want [gone]", got)
	}
	f, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if f.CurrentContext != "" || len(f.Contexts) != 0 {
		t.Errorf("Load = %+v, want an empty file", f)
	}
}

func contextNames(cs []*contexts.Context) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func docNames(doc map[string]any) []string {
	var out []string
	list, _ := doc["contexts"].([]any)
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			name, _ := m["name"].(string)
			out = append(out, name)
		}
	}
	return out
}

func TestKeychainAccount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		c    *contexts.Context
		want string
	}{
		{"sub", &contexts.Context{Sub: "acct-1"}, "acct-1"},
		{"legacy handle", &contexts.Context{LegacyHandle: "octocat"}, "octocat"},
		{"sub wins", &contexts.Context{Sub: "acct-1", LegacyHandle: "octocat"}, "acct-1"},
		{"nil", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.c.KeychainAccount(); got != tc.want {
				t.Errorf("KeychainAccount() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHandle_WrittenAsTheSubOnceSet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, `{"contexts":[{"name":"a","sub":"acct-1","handle":"octocat"},{"name":"b","handle":"hubot"}]}`)
	f, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := f.Find("a").LegacyHandle; got != "" {
		t.Errorf(`LegacyHandle of an entry with a sub = %q, want ""`, got)
	}
	if got := f.Find("b").LegacyHandle; got != "hubot" {
		t.Errorf("LegacyHandle = %q, want hubot", got)
	}
	f.Find("b").Sub = "acct-2"
	if err := contexts.Save(dir, f); err != nil {
		t.Fatalf("Save: %v", err)
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "a"), "handle", "acct-1")
	wantField(t, contextByName(t, doc, "b"), "handle", "acct-2")
}

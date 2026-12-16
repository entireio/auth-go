package contexts_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entireio/auth-go/contexts"
)

func TestLoad_MissingOrEmptyFileReturnsEmpty(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		seed *string
	}{
		{name: "missing"},
		{name: "empty", seed: new("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tc.seed != nil {
				writeRaw(t, dir, *tc.seed)
			}
			f, err := contexts.Load(dir)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if f == nil || f.CurrentContext != "" || len(f.Contexts) != 0 {
				t.Fatalf("Load = %+v, want an empty File", f)
			}
		})
	}
}

func TestLoad_RejectsMalformedJSON(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, "{not json")
	if _, err := contexts.Load(dir); err == nil {
		t.Fatal("Load of malformed JSON = nil error")
	}
}

func TestSaveLoad_RoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	want := &contexts.File{
		CurrentContext: "eu-paul",
		Contexts: []*contexts.Context{
			{Name: "eu-paul", CoreURL: "https://eu.example", ProviderID: "github:583231", KeychainService: "entire-core:eu-paul", JurisdictionAudiences: []string{"https://eu.example"}},
			{Name: "us-superadmin", CoreURL: "https://us.example", ProviderID: "google:1018", KeychainService: "entire-core:us-superadmin"},
		},
	}
	if err := contexts.Save(dir, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if g, w := mustJSON(t, got), mustJSON(t, want); g != w {
		t.Errorf("round-trip mismatch\n got: %s\nwant: %s", g, w)
	}
}

func TestSave_PrivateFileAndDirNoLeftovers(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "entire")
	if err := contexts.Save(dir, &contexts.File{CurrentContext: "x"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if runtime.GOOS != "windows" {
		assertPerm(t, filepath.Join(dir, contexts.FileName), 0o600)
		assertPerm(t, dir, 0o700)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != contexts.FileName && e.Name() != contexts.FileName+".lock" {
			t.Errorf("leftover file in config dir: %s", e.Name())
		}
	}
}

func TestFilePath_TightensExistingDir(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no unix permission bits on Windows")
	}
	for _, tc := range []struct {
		before, after os.FileMode
	}{
		{0o755, 0o700},
		{0o777, 0o700},
		{0o555, 0o500},
		{0o700, 0o700},
		{0o500, 0o500},
	} {
		t.Run(tc.before.String(), func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "entire")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tc.before); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			path, err := contexts.FilePath(dir)
			if err != nil {
				t.Fatalf("FilePath: %v", err)
			}
			if path != filepath.Join(dir, contexts.FileName) {
				t.Errorf("FilePath = %q", path)
			}
			assertPerm(t, dir, tc.after)
		})
	}
}

func TestEntryPoints_RefuseRelativeConfigDirWithoutSideEffects(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(dir string) error
	}{
		{"FilePath", func(d string) error { _, err := contexts.FilePath(d); return err }},
		{"Load", func(d string) error { _, err := contexts.Load(d); return err }},
		{"Save", func(d string) error { return contexts.Save(d, &contexts.File{}) }},
		{"Modify", func(d string) error {
			return contexts.Modify(d, func(*contexts.File) (bool, error) { return true, nil })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			t.Chdir(cwd)

			err := tc.call("relative-config")
			if err == nil || !strings.Contains(err.Error(), "absolute") {
				t.Fatalf("%s = %v, want an absolute-path error", tc.name, err)
			}
			entries, err := os.ReadDir(cwd)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				t.Errorf("%s left %q in the working directory", tc.name, e.Name())
			}
		})
	}
}

func TestLoad_RefusesSymlinkedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"current_context":"evil"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, contexts.FileName)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := contexts.Load(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Load through a symlink = %v, want a symlink refusal", err)
	}
}

func TestSave_ReplacesSymlinkInsteadOfFollowingIt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	const original = `{"untouched":true}`
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, contexts.FileName)
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := contexts.Save(dir, &contexts.File{CurrentContext: "x"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if got := readRaw(t, target); got != original {
		t.Errorf("symlink target was written: %s", got)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("contexts.json mode = %v, want a regular file", info.Mode())
	}
}

func TestLoad_RefusesNonRegularFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, contexts.FileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := contexts.Load(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Load of a directory = %v, want a regular-file refusal", err)
	}
}

func TestLoad_DropsNilAndNamelessEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, `{
  "current_context": "real",
  "contexts": [
    null,
    {"core_url": "https://nameless.example", "handle": "x"},
    {"name": "real", "core_url": "https://eu.example", "handle": "paul", "keychain_service": "kc:real"}
  ]
}`)
	got, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if names := got.Names(); !slices.Equal(names, []string{"real"}) {
		t.Fatalf("Names = %v, want [real]", names)
	}
	if got.CurrentContext != "real" {
		t.Fatalf("CurrentContext = %q, want real", got.CurrentContext)
	}
}

func TestUpsert(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		start        *contexts.File
		upserts      []*contexts.Context
		wantNames    []string
		wantCurrent  string
		wantProvider map[string]string
	}{
		{
			name:        "first add becomes current",
			start:       &contexts.File{},
			upserts:     []*contexts.Context{{Name: "first"}},
			wantNames:   []string{"first"},
			wantCurrent: "first",
		},
		{
			name:        "second add keeps current",
			start:       &contexts.File{},
			upserts:     []*contexts.Context{{Name: "first"}, {Name: "second"}},
			wantNames:   []string{"first", "second"},
			wantCurrent: "first",
		},
		{
			name:         "replaces by name in place",
			start:        &contexts.File{CurrentContext: "a", Contexts: []*contexts.Context{{Name: "a"}, {Name: "x", ProviderID: "github:1"}, {Name: "b"}}},
			upserts:      []*contexts.Context{{Name: "x", ProviderID: "github:2"}},
			wantNames:    []string{"a", "x", "b"},
			wantCurrent:  "a",
			wantProvider: map[string]string{"x": "github:2"},
		},
		{
			name:         "skips nil entries",
			start:        &contexts.File{Contexts: []*contexts.Context{nil, {Name: "x", ProviderID: "github:1"}, nil}},
			upserts:      []*contexts.Context{{Name: "x", ProviderID: "github:2"}, {Name: "y"}},
			wantNames:    []string{"x", "y"},
			wantCurrent:  "x",
			wantProvider: map[string]string{"x": "github:2"},
		},
		{
			name:        "ignores nil and nameless",
			start:       &contexts.File{},
			upserts:     []*contexts.Context{nil, {ProviderID: "github:3"}},
			wantNames:   []string{},
			wantCurrent: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := tc.start
			for _, c := range tc.upserts {
				f.Upsert(c)
			}
			if got := f.Names(); !slices.Equal(got, tc.wantNames) {
				t.Errorf("Names = %v, want %v", got, tc.wantNames)
			}
			if f.CurrentContext != tc.wantCurrent {
				t.Errorf("CurrentContext = %q, want %q", f.CurrentContext, tc.wantCurrent)
			}
			for name, id := range tc.wantProvider {
				if c := f.Find(name); c == nil || c.ProviderID != id {
					t.Errorf("Find(%q) = %+v, want provider ID %q", name, c, id)
				}
			}
		})
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		current     string
		contexts    []string
		del         string
		wantNames   []string
		wantCurrent string
	}{
		{"other context keeps current", "stays", []string{"stays", "doomed"}, "doomed", []string{"stays"}, "stays"},
		{"current clears current, no fallback", "first", []string{"first", "second"}, "first", []string{"second"}, ""},
		{"last clears current", "only", []string{"only"}, "only", []string{}, ""},
		{"unknown name is a no-op", "a", []string{"a"}, "zzz", []string{"a"}, "a"},
		{"empty name is a no-op", "a", []string{"a"}, "", []string{"a"}, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &contexts.File{CurrentContext: tc.current}
			for _, n := range tc.contexts {
				f.Contexts = append(f.Contexts, &contexts.Context{Name: n})
			}
			f.Delete(tc.del)
			if got := f.Names(); !slices.Equal(got, tc.wantNames) {
				t.Errorf("Names = %v, want %v", got, tc.wantNames)
			}
			if f.CurrentContext != tc.wantCurrent {
				t.Errorf("CurrentContext = %q, want %q", f.CurrentContext, tc.wantCurrent)
			}
		})
	}
}

func TestContextsForIssuer(t *testing.T) {
	t.Parallel()
	f := &contexts.File{Contexts: []*contexts.Context{
		{Name: "a", CoreURL: "https://us.example/"},
		nil,
		{Name: "b", CoreURL: "https://eu.example"},
		{Name: "c", CoreURL: "https://us.example"},
	}}
	for _, tc := range []struct {
		issuer string
		want   []string
	}{
		{"https://us.example", []string{"a", "c"}},
		{"https://us.example/", []string{"a", "c"}},
		{"https://eu.example", []string{"b"}},
		{"https://nowhere.example", nil},
	} {
		t.Run(tc.issuer, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, c := range f.ContextsForIssuer(tc.issuer) {
				got = append(got, c.Name)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("ContextsForIssuer(%q) = %v, want %v", tc.issuer, got, tc.want)
			}
		})
	}
}

func TestNilFileAccessors(t *testing.T) {
	t.Parallel()
	var f *contexts.File
	if f.Find("x") != nil || f.ContextsForIssuer("x") != nil || f.Names() != nil {
		t.Fatal("nil *File accessors must return nothing")
	}
	f.Delete("x")
	f.Upsert(&contexts.Context{Name: "x"})
}

func TestModify(t *testing.T) {
	t.Parallel()
	errBoom := errors.New("boom")
	for _, tc := range []struct {
		name        string
		fn          func(*contexts.File) (bool, error)
		wantErr     error
		wantCurrent string
		wantWrite   bool
	}{
		{
			name: "applies and persists",
			fn: func(f *contexts.File) (bool, error) {
				f.Upsert(&contexts.Context{Name: "alice"})
				f.CurrentContext = "alice"
				return true, nil
			},
			wantCurrent: "alice",
			wantWrite:   true,
		},
		{
			name: "unchanged skips the write",
			fn: func(f *contexts.File) (bool, error) {
				f.CurrentContext = "ignored"
				return false, nil
			},
			wantCurrent: "original",
		},
		{
			name: "error discards the change",
			fn: func(f *contexts.File) (bool, error) {
				f.CurrentContext = "mutated"
				return true, errBoom
			},
			wantErr:     errBoom,
			wantCurrent: "original",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := contexts.Save(dir, &contexts.File{CurrentContext: "original"}); err != nil {
				t.Fatalf("Save: %v", err)
			}
			path := filepath.Join(dir, contexts.FileName)
			past := time.Now().Add(-time.Hour).Truncate(time.Second)
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}

			if err := contexts.Modify(dir, tc.fn); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Modify error = %v, want %v", err, tc.wantErr)
			}

			got, err := contexts.Load(dir)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got.CurrentContext != tc.wantCurrent {
				t.Errorf("CurrentContext = %q, want %q", got.CurrentContext, tc.wantCurrent)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if wrote := !info.ModTime().Equal(past); wrote != tc.wantWrite {
				t.Errorf("file rewritten = %v, want %v", wrote, tc.wantWrite)
			}
		})
	}
}

func TestModify_HoldsLockAcrossReadAndWrite(t *testing.T) {
	t.Parallel()
	const n = 25
	dir := t.TempDir()
	if err := contexts.Save(dir, &contexts.File{CurrentContext: "0"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if err := contexts.Modify(dir, func(f *contexts.File) (bool, error) {
				cur, err := strconv.Atoi(f.CurrentContext)
				if err != nil {
					return false, err
				}
				f.CurrentContext = strconv.Itoa(cur + 1)
				return true, nil
			}); err != nil {
				t.Errorf("Modify: %v", err)
			}
		})
	}
	wg.Wait()
	got, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.CurrentContext != strconv.Itoa(n) {
		t.Errorf("CurrentContext = %q, want %d (lost updates)", got.CurrentContext, n)
	}
}

func writeRaw(t *testing.T, dir, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, contexts.FileName), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readRaw(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func assertPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s perm = %#o, want %#o", filepath.Base(path), got, want)
	}
}

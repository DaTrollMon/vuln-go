package cache

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/DaTrollMon/vuln-go/internal/nvd"
)

func record(t *testing.T, raw string) nvd.Record {
	t.Helper()
	r, err := nvd.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUpsertAndSearch(t *testing.T) {
	ctx := context.Background()
	c, err := Open(ctx, filepath.Join(t.TempDir(), "with space?.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	old := record(t, `{"id":"CVE-2021-1","published":"2021-01-01T00:00:00.000","lastModified":"2021-01-02T00:00:00.000","vulnStatus":"Received"}`)
	kev := record(t, `{"id":"CVE-2022-2","published":"2022-05-05T10:00:00.000","lastModified":"2022-06-01T00:00:00.000","vulnStatus":"Analyzed","cisaExploitAdd":"2022-05-10"}`)
	if err := c.Upsert(ctx, []nvd.Record{old, kev}); err != nil {
		t.Fatal(err)
	}
	updated := record(t, `{"id":"CVE-2021-1","published":"2021-01-01T00:00:00.000","lastModified":"2023-01-01T00:00:00.000","vulnStatus":"Modified","extra":true}`)
	if err := c.Upsert(ctx, []nvd.Record{updated}); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Count(ctx); err != nil || n != 2 {
		t.Fatalf("Count = %d, %v; want 2", n, err)
	}

	tests := []struct {
		name  string
		query Query
		want  []string
	}{
		{"all, newest first", Query{}, []string{"CVE-2022-2", "CVE-2021-1"}},
		{"id ignores case", Query{ID: "cve-2021-1"}, []string{"CVE-2021-1"}},
		{"status ignores case", Query{Status: "modified"}, []string{"CVE-2021-1"}},
		{"replaced status", Query{Status: "Received"}, nil},
		{"published since is inclusive", Query{PublishedSince: "2022-05-05"}, []string{"CVE-2022-2"}},
		{"published before is exclusive", Query{PublishedBefore: "2022-05-05"}, []string{"CVE-2021-1"}},
		{"modified range", Query{ModifiedSince: "2022-01-01", ModifiedBefore: "2023-01-01"}, []string{"CVE-2022-2"}},
		{"kev only", Query{KEVOnly: true}, []string{"CVE-2022-2"}},
		{"kev since", Query{KEVSince: "2022-05-11"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.query.Limit = 10
			got, err := c.Search(ctx, tt.query)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d records, want %v", len(got), tt.want)
			}
			for i := range got {
				if got[i].ID != tt.want[i] {
					t.Errorf("record %d = %s, want %s", i, got[i].ID, tt.want[i])
				}
			}
		})
	}

	got, err := c.Search(ctx, Query{ID: "CVE-2021-1", Limit: 1})
	if err != nil || len(got) != 1 || string(got[0].Raw) != string(updated.Raw) {
		t.Fatalf("raw JSON not preserved: %v, %v", got, err)
	}
}

func TestReplaceKeepsOldCacheOnFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "c.db")
	add := func(id string) func(*Cache) error {
		return func(c *Cache) error {
			return c.Upsert(ctx, []nvd.Record{record(t, `{"id":"`+id+`"}`)})
		}
	}
	if err := Replace(ctx, path, add("CVE-1")); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := Replace(ctx, path, func(*Cache) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("Replace error = %v, want boom", err)
	}
	check := func(want string) {
		t.Helper()
		c, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		got, err := c.Search(ctx, Query{Limit: 10})
		if err != nil || len(got) != 1 || got[0].ID != want {
			t.Fatalf("got %v, %v; want only %s", got, err, want)
		}
	}
	check("CVE-1")
	if err := Replace(ctx, path, add("CVE-2")); err != nil {
		t.Fatal(err)
	}
	check("CVE-2")
	if files, _ := filepath.Glob(filepath.Join(dir, "*")); len(files) != 1 {
		t.Errorf("leftover files: %v", files)
	}
}

package syncer

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/DaTrollMon/vuln-go/internal/cache"
	"github.com/DaTrollMon/vuln-go/internal/vulncheck"
)

type fakeSource struct {
	created   time.Time
	backup    []byte
	changes   []json.RawMessage
	changeErr error

	downloads int
	since     time.Time
}

func (f *fakeSource) LatestBackup(context.Context) (vulncheck.Backup, error) {
	return vulncheck.Backup{Created: f.created}, nil
}

func (f *fakeSource) Download(_ context.Context, _ vulncheck.Backup, w io.Writer) error {
	f.downloads++
	_, err := w.Write(f.backup)
	return err
}

func (f *fakeSource) ChangedSince(_ context.Context, since time.Time, fn func([]json.RawMessage) error) error {
	f.since = since
	if len(f.changes) > 0 {
		if err := fn(f.changes); err != nil {
			return err
		}
	}
	return f.changeErr
}

func backupZip(t *testing.T, doc string) []byte {
	t.Helper()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(doc))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	w, err := archive.Create("nvdcve-2.0-000.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(gz.Bytes())
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func state(t *testing.T, path string) (int, time.Time) {
	t.Helper()
	ctx := context.Background()
	c, err := cache.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n, err := c.Count(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at, err := c.SyncedAt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return n, at
}

func TestRun(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 1, 10, 8, 0, 0, 0, time.UTC)
	source := &fakeSource{
		created:   created,
		backup:    backupZip(t, `{"vulnerabilities":[{"cve":{"id":"CVE-1"}}]}`),
		changes:   []json.RawMessage{json.RawMessage(`{"id":"CVE-2"}`)},
		changeErr: errors.New("network down"),
	}
	s := &Syncer{Source: source, Path: filepath.Join(t.TempDir(), "sub", "c.db"), Logf: t.Logf}

	// A failed update keeps the saved records but does not advance the sync time.
	if err := s.Run(ctx, false); !errors.Is(err, source.changeErr) {
		t.Fatalf("Run error = %v", err)
	}
	if n, at := state(t, s.Path); n != 2 || !at.Equal(created) {
		t.Fatalf("after failure: %d records, synced %v", n, at)
	}

	// The next run resumes from the same point without downloading again.
	source.changeErr = nil
	if err := s.Run(ctx, false); err != nil {
		t.Fatal(err)
	}
	if source.downloads != 1 {
		t.Errorf("downloads = %d, want 1", source.downloads)
	}
	if want := created.Add(-overlap); !source.since.Equal(want) {
		t.Errorf("since = %v, want %v", source.since, want)
	}
	if _, at := state(t, s.Path); !at.After(created) {
		t.Errorf("sync time did not advance: %v", at)
	}

	// Refresh rebuilds from the backup, dropping records it does not contain.
	source.changes = nil
	if err := s.Run(ctx, true); err != nil {
		t.Fatal(err)
	}
	if n, _ := state(t, s.Path); n != 1 || source.downloads != 2 {
		t.Errorf("after refresh: %d records, %d downloads", n, source.downloads)
	}
}

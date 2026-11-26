// Package syncer keeps the local cache up to date.
package syncer

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DaTrollMon/vuln-go/internal/cache"
	"github.com/DaTrollMon/vuln-go/internal/nvd"
	"github.com/DaTrollMon/vuln-go/internal/vulncheck"
)

// overlap is how far before the last sync updates are re-requested, to pick up
// records that reached the index late.
const overlap = 24 * time.Hour

// Source supplies CVE data. *vulncheck.Client implements it.
type Source interface {
	LatestBackup(ctx context.Context) (vulncheck.Backup, error)
	Download(ctx context.Context, b vulncheck.Backup, w io.Writer) error
	ChangedSince(ctx context.Context, since time.Time, fn func([]json.RawMessage) error) error
}

// Syncer loads and updates the cache at Path.
type Syncer struct {
	Source Source
	Path   string
	Logf   func(format string, args ...any)
}

// Run brings the cache up to date. It loads the full backup if the cache has
// never been loaded or refresh is true, then applies later changes.
func (s *Syncer) Run(ctx context.Context, refresh bool) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return fmt.Errorf("create cache directory: %w", err)
	}
	if !refresh {
		loaded, err := s.loaded(ctx)
		if err != nil {
			return err
		}
		refresh = !loaded
	}
	if refresh {
		if err := s.fullLoad(ctx); err != nil {
			return fmt.Errorf("full load: %w", err)
		}
	}
	if err := s.update(ctx); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	return nil
}

func (s *Syncer) loaded(ctx context.Context) (bool, error) {
	if _, err := os.Stat(s.Path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	c, err := cache.Open(ctx, s.Path)
	if err != nil {
		return false, err
	}
	defer c.Close()
	syncedAt, err := c.SyncedAt(ctx)
	return !syncedAt.IsZero(), err
}

func (s *Syncer) fullLoad(ctx context.Context) error {
	backup, err := s.Source.LatestBackup(ctx)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(s.Path), "backup-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()

	s.Logf("downloading backup from %s", backup.Created.UTC().Format(time.RFC3339))
	if err := s.Source.Download(ctx, backup, file); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	archive, err := zip.NewReader(file, info.Size())
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}

	return cache.Replace(ctx, s.Path, func(c *cache.Cache) error {
		total := 0
		for i, entry := range archive.File {
			if !strings.HasSuffix(entry.Name, ".json.gz") {
				continue
			}
			records, err := readEntry(entry)
			if err != nil {
				return fmt.Errorf("read %s: %w", entry.Name, err)
			}
			if err := c.Upsert(ctx, records); err != nil {
				return err
			}
			total += len(records)
			if (i+1)%20 == 0 || i+1 == len(archive.File) {
				s.Logf("loaded %d of %d files (%d records)", i+1, len(archive.File), total)
			}
		}
		if total == 0 {
			return errors.New("backup contains no records")
		}
		return c.SetSyncedAt(ctx, backup.Created)
	})
}

// readEntry reads one gzip-compressed file of the backup.
func readEntry(entry *zip.File) ([]nvd.Record, error) {
	f, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE json.RawMessage `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(zr).Decode(&doc); err != nil {
		return nil, err
	}
	// Read to the end so that gzip verifies its checksum.
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return nil, err
	}
	records := make([]nvd.Record, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		r, err := nvd.Parse(v.CVE)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, nil
}

func (s *Syncer) update(ctx context.Context) error {
	c, err := cache.Open(ctx, s.Path)
	if err != nil {
		return err
	}
	defer c.Close()

	last, err := c.SyncedAt(ctx)
	if err != nil {
		return err
	}
	started := time.Now()
	since := last.Add(-overlap)
	s.Logf("fetching changes since %s", since.UTC().Format(time.DateOnly))

	total := 0
	err = s.Source.ChangedSince(ctx, since, func(page []json.RawMessage) error {
		records := make([]nvd.Record, 0, len(page))
		for _, raw := range page {
			r, err := nvd.Parse(raw)
			if err != nil {
				return err
			}
			records = append(records, r)
		}
		if err := c.Upsert(ctx, records); err != nil {
			return err
		}
		total += len(records)
		s.Logf("applied %d changed records", total)
		return nil
	})
	if err != nil {
		return err
	}
	// Advance only now that every page has been saved.
	return c.SetSyncedAt(ctx, started)
}

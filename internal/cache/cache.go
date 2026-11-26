// Package cache stores CVE records in a SQLite database.
package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/DaTrollMon/vuln-go/internal/nvd"
)

const schema = `
CREATE TABLE IF NOT EXISTS cves (
	id            TEXT PRIMARY KEY,
	published     TEXT NOT NULL,
	last_modified TEXT NOT NULL,
	status        TEXT NOT NULL,
	kev_date      TEXT,
	raw           BLOB NOT NULL -- gzip-compressed JSON
);
CREATE INDEX IF NOT EXISTS cves_published ON cves (published);
CREATE INDEX IF NOT EXISTS cves_last_modified ON cves (last_modified);
CREATE INDEX IF NOT EXISTS cves_status ON cves (status COLLATE NOCASE, published);
CREATE INDEX IF NOT EXISTS cves_kev_date ON cves (kev_date) WHERE kev_date IS NOT NULL;
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);`

const syncedAtKey = "synced_at"

// Cache is an open CVE database.
type Cache struct {
	db *sql.DB
}

// Open opens the database at path, creating it if necessary.
func Open(ctx context.Context, path string) (*Cache, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "_pragma=busy_timeout(10000)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open cache: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("open cache %s: %w", path, err)
	}
	return &Cache{db: db}, nil
}

// Close closes the database.
func (c *Cache) Close() error { return c.db.Close() }

// SyncedAt returns the time up to which the cache is current. The zero time
// means the cache has never been loaded.
func (c *Cache) SyncedAt(ctx context.Context) (time.Time, error) {
	var value string
	err := c.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, syncedAtKey).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read sync time: %w", err)
	}
	return time.Parse(time.RFC3339, value)
}

// SetSyncedAt records the time up to which the cache is current.
func (c *Cache) SetSyncedAt(ctx context.Context, t time.Time) error {
	_, err := c.db.ExecContext(ctx,
		`INSERT INTO meta (key, value) VALUES (?, ?)
		 ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		syncedAtKey, t.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("save sync time: %w", err)
	}
	return nil
}

// Upsert inserts the records, replacing any with the same ID, in one transaction.
func (c *Cache) Upsert(ctx context.Context, records []nvd.Record) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("save records: %w", err)
	}
	defer tx.Rollback() // no-op after a successful commit

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO cves (id, published, last_modified, status, kev_date, raw)
		 VALUES (?, ?, ?, ?, NULLIF(?, ''), ?)
		 ON CONFLICT (id) DO UPDATE SET
			published     = excluded.published,
			last_modified = excluded.last_modified,
			status        = excluded.status,
			kev_date      = excluded.kev_date,
			raw           = excluded.raw`)
	if err != nil {
		return fmt.Errorf("save records: %w", err)
	}
	defer stmt.Close()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, r := range records {
		buf.Reset()
		zw.Reset(&buf)
		if _, err := zw.Write(r.Raw); err != nil {
			return fmt.Errorf("compress %s: %w", r.ID, err)
		}
		if err := zw.Close(); err != nil {
			return fmt.Errorf("compress %s: %w", r.ID, err)
		}
		if _, err := stmt.ExecContext(ctx, r.ID, r.Published, r.LastModified, r.Status, r.KEVDate, buf.Bytes()); err != nil {
			return fmt.Errorf("save %s: %w", r.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("save records: %w", err)
	}
	return nil
}

// Count returns the number of cached records.
func (c *Cache) Count(ctx context.Context) (int, error) {
	var n int
	if err := c.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cves`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count records: %w", err)
	}
	return n, nil
}

// Query selects cached records. Zero-valued fields do not filter. Dates are
// YYYY-MM-DD; "Since" bounds are inclusive and "Before" bounds are exclusive.
type Query struct {
	ID              string
	Status          string
	PublishedSince  string
	PublishedBefore string
	ModifiedSince   string
	ModifiedBefore  string
	KEVOnly         bool
	KEVSince        string
	Limit           int
}

// Search returns matching records, most recently published first.
func (c *Cache) Search(ctx context.Context, q Query) ([]nvd.Record, error) {
	var (
		where []string
		args  []any
	)
	filter := func(clause, value string) {
		if value != "" {
			where = append(where, clause)
			args = append(args, value)
		}
	}
	filter("id = ?", strings.ToUpper(q.ID))
	filter("status = ? COLLATE NOCASE", q.Status)
	filter("published >= ?", q.PublishedSince)
	filter("published < ?", q.PublishedBefore)
	filter("last_modified >= ?", q.ModifiedSince)
	filter("last_modified < ?", q.ModifiedBefore)
	filter("kev_date >= ?", q.KEVSince)
	if q.KEVOnly {
		where = append(where, "kev_date IS NOT NULL")
	}

	stmt := `SELECT id, published, last_modified, status, COALESCE(kev_date, ''), raw FROM cves`
	if len(where) > 0 {
		stmt += " WHERE " + strings.Join(where, " AND ")
	}
	stmt += " ORDER BY published DESC, id DESC LIMIT ?"
	args = append(args, q.Limit)

	rows, err := c.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("search: %w", err)
	}
	defer rows.Close()

	var records []nvd.Record
	for rows.Next() {
		var (
			r          nvd.Record
			compressed []byte
		)
		if err := rows.Scan(&r.ID, &r.Published, &r.LastModified, &r.Status, &r.KEVDate, &compressed); err != nil {
			return nil, fmt.Errorf("search: %w", err)
		}
		zr, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return nil, fmt.Errorf("decompress %s: %w", r.ID, err)
		}
		if r.Raw, err = io.ReadAll(zr); err != nil {
			return nil, fmt.Errorf("decompress %s: %w", r.ID, err)
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("search: %w", err)
	}
	return records, nil
}

// Replace builds a new database using fill and atomically moves it to path.
// If fill fails, any existing database at path is left untouched.
func Replace(ctx context.Context, path string, fill func(*Cache) error) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".new-*")
	if err != nil {
		return fmt.Errorf("create new cache: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("create new cache: %w", err)
	}
	defer func() {
		if err != nil {
			os.Remove(tmpPath)
			os.Remove(tmpPath + "-journal")
		}
	}()

	fresh, err := Open(ctx, tmpPath)
	if err != nil {
		return err
	}
	if err := fill(fresh); err != nil {
		fresh.Close()
		return err
	}
	if err := fresh.Close(); err != nil {
		return fmt.Errorf("close new cache: %w", err)
	}

	// Opening the old database first lets SQLite finish recovering from any
	// interrupted write, so no stale journal is applied to the new file.
	if _, statErr := os.Stat(path); statErr == nil {
		if old, openErr := Open(ctx, path); openErr == nil {
			old.Close()
		} else {
			os.Remove(path + "-journal")
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install new cache: %w", err)
	}
	return nil
}

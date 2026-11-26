// Command vuln-go keeps a local SQLite cache of VulnCheck's nist-nvd2 index
// and searches it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/DaTrollMon/vuln-go/internal/cache"
	"github.com/DaTrollMon/vuln-go/internal/nvd"
	"github.com/DaTrollMon/vuln-go/internal/syncer"
	"github.com/DaTrollMon/vuln-go/internal/vulncheck"
)

func main() {
	log.SetFlags(0)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		stop()
		log.Fatal("vuln-go: ", err)
	}
}

type options struct {
	db      string
	refresh bool
	offline bool
	json    bool
	query   cache.Query
}

func parseFlags(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("vuln-go", flag.ContinueOnError)
	fs.StringVar(&o.db, "db", "", "cache database `path` (default: the user cache directory)")
	fs.BoolVar(&o.refresh, "refresh", false, "rebuild the cache from the full backup")
	fs.BoolVar(&o.offline, "offline", false, "search the cache without updating it")
	fs.BoolVar(&o.json, "json", false, "print the full records as JSON")
	fs.StringVar(&o.query.ID, "id", "", "CVE `ID`, such as CVE-2021-44228")
	fs.StringVar(&o.query.Status, "status", "", "vulnerability `status`, such as Analyzed")
	fs.StringVar(&o.query.PublishedSince, "published-since", "", "published on or after `date` (YYYY-MM-DD)")
	fs.StringVar(&o.query.PublishedBefore, "published-before", "", "published before `date`")
	fs.StringVar(&o.query.ModifiedSince, "modified-since", "", "modified on or after `date`")
	fs.StringVar(&o.query.ModifiedBefore, "modified-before", "", "modified before `date`")
	fs.BoolVar(&o.query.KEVOnly, "kev", false, "only CVEs in the CISA Known Exploited Vulnerabilities catalog")
	fs.StringVar(&o.query.KEVSince, "kev-since", "", "added to that catalog on or after `date`")
	fs.IntVar(&o.query.Limit, "limit", 10, "maximum `number` of results")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if o.refresh && o.offline {
		return o, errors.New("-refresh and -offline cannot be used together")
	}
	if o.query.Limit < 1 {
		return o, errors.New("-limit must be at least 1")
	}
	for name, value := range map[string]string{
		"published-since":  o.query.PublishedSince,
		"published-before": o.query.PublishedBefore,
		"modified-since":   o.query.ModifiedSince,
		"modified-before":  o.query.ModifiedBefore,
		"kev-since":        o.query.KEVSince,
	} {
		if value == "" {
			continue
		}
		if _, err := time.Parse(time.DateOnly, value); err != nil {
			return o, fmt.Errorf("-%s: %q is not a YYYY-MM-DD date", name, value)
		}
	}
	if o.db == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return o, fmt.Errorf("find cache directory (use -db): %w", err)
		}
		o.db = filepath.Join(dir, "vuln-go", "nist-nvd2.db")
	}
	return o, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	o, err := parseFlags(args)
	if err != nil {
		return err
	}

	if !o.offline {
		token := os.Getenv("VULNCHECK_API_TOKEN")
		if token == "" {
			return errors.New("VULNCHECK_API_TOKEN is not set (use -offline to search without updating)")
		}
		s := &syncer.Syncer{Source: vulncheck.New(token), Path: o.db, Logf: log.Printf}
		if err := s.Run(ctx, o.refresh); err != nil {
			return err
		}
	} else if _, err := os.Stat(o.db); err != nil {
		return fmt.Errorf("no cache to search (run once without -offline): %w", err)
	}

	c, err := cache.Open(ctx, o.db)
	if err != nil {
		return err
	}
	defer c.Close()

	records, err := c.Search(ctx, o.query)
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(out, records)
	}
	count, err := c.Count(ctx)
	if err != nil {
		return err
	}
	syncedAt, err := c.SyncedAt(ctx)
	if err != nil {
		return err
	}
	if syncedAt.IsZero() {
		return errors.New("the cache has never been loaded (run once without -offline)")
	}
	fmt.Fprintf(out, "%d CVEs cached, current as of %s; showing %d\n",
		count, syncedAt.UTC().Format(time.RFC3339), len(records))
	return printTable(out, records)
}

func printTable(out io.Writer, records []nvd.Record) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tPUBLISHED\tMODIFIED\tSTATUS\tKEV ADDED")
	for _, r := range records {
		kev := r.KEVDate
		if kev == "" {
			kev = "-"
		}
		// Timestamps begin with a ten-character date.
		fmt.Fprintf(w, "%s\t%.10s\t%.10s\t%s\t%s\n", r.ID, r.Published, r.LastModified, r.Status, kev)
	}
	return w.Flush()
}

func printJSON(out io.Writer, records []nvd.Record) error {
	raw := make([]json.RawMessage, len(records))
	for i, r := range records {
		raw[i] = r.Raw
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(raw)
}

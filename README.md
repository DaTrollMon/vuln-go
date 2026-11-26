# vuln-go

A command-line tool that keeps a local SQLite cache of VulnCheck's
[NIST NVD 2.0](https://api.vulncheck.com/v3/index/nist-nvd2) index and searches it.

## Requirements

- Go 1.27.4 or later (no C compiler needed)
- A VulnCheck API token with access to `nist-nvd2`, in `VULNCHECK_API_TOKEN`
- About 3.5 GB of free disk space for a full load (the cache itself is about 1.4 GB)

## Usage

```sh
make build
./bin/vuln-go                      # update the cache, show the newest CVEs
./bin/vuln-go -id CVE-2021-44228
./bin/vuln-go -kev-since 2026-11-01 -limit 20
./bin/vuln-go -offline -status Analyzed -published-since 2026-11-01
./bin/vuln-go -offline -id CVE-2021-44228 -json
```

Flags that filter results can be combined. Dates are `YYYY-MM-DD`; `since`
includes the date and `before` excludes it. Run `./bin/vuln-go -h` for all flags.

## How the cache is updated

1. The first run downloads the full backup (about 700 MB), verifies its SHA-256
   checksum and loads it. This took about two minutes when first tested.
2. Every run without `-offline` then fetches records modified since the day
   before the last successful sync, and inserts or replaces them by CVE ID.
3. The sync time advances only after every page has been saved, so an
   interrupted update is repeated on the next run.
4. `-refresh` rebuilds the cache from the latest backup. The old cache is kept
   until the new one is complete.

Updates are selected by NVD's `lastModified` date. It is not confirmed that
changes to VulnCheck's own fields alter that date, so run `-refresh` from time
to time (for example weekly). It is also faster than an update after a long gap.

Do not run `-refresh` while another copy of the tool is updating the same cache.

The cache is stored in the user cache directory
(`~/Library/Caches/vuln-go/` on macOS, `~/.cache/vuln-go/` on Linux).
Use `-db` to choose another path.

## Layout

| Path | Contents |
|---|---|
| `cmd/vuln-go` | Command-line entry point |
| `internal/nvd` | CVE record type |
| `internal/cache` | SQLite storage and search |
| `internal/vulncheck` | VulnCheck API client |
| `internal/syncer` | Full load and incremental updates |

## Development

```sh
make check   # gofmt, go vet and tests
```

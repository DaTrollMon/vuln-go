// Package vulncheck fetches the nist-nvd2 index from the VulnCheck API.
package vulncheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	sdk "github.com/vulncheck-oss/sdk-go-v2/v2"
)

const (
	index    = "nist-nvd2"
	pageSize = 2000
	attempts = 3
)

// Client calls the VulnCheck API.
type Client struct {
	api        *sdk.APIClient
	token      string
	download   *http.Client
	retryDelay time.Duration
}

// New returns a client that authenticates with token.
func New(token string) *Client {
	cfg := sdk.NewConfiguration()
	cfg.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	return &Client{
		api:   sdk.NewAPIClient(cfg),
		token: token,
		// Backups are large, so downloads are bounded only by the context.
		download:   &http.Client{},
		retryDelay: 2 * time.Second,
	}
}

func (c *Client) auth(ctx context.Context) context.Context {
	return context.WithValue(ctx, sdk.ContextAPIKeys, map[string]sdk.APIKey{
		"Bearer": {Key: c.token, Prefix: "Bearer"},
	})
}

// apiError adds the response body, which explains failures such as
// 402 Payment Required, to an SDK error.
func apiError(err error) error {
	var apiErr *sdk.GenericOpenAPIError
	if errors.As(err, &apiErr) && len(apiErr.Body()) > 0 {
		return fmt.Errorf("%w: %.500s", err, apiErr.Body())
	}
	return err
}

// ChangedSince calls fn with each page of records modified on or after the
// given date (UTC).
func (c *Client) ChangedSince(ctx context.Context, since time.Time, fn func(page []json.RawMessage) error) error {
	date := since.UTC().Format(time.DateOnly)
	cursor := ""
	received := 0
	for {
		page, err := c.page(ctx, date, cursor)
		if err != nil {
			return fmt.Errorf("fetch changes since %s: %w", date, err)
		}
		received += len(page.Data)
		if len(page.Data) > 0 {
			if err := fn(page.Data); err != nil {
				return err
			}
		}
		next := page.Meta.NextCursor
		if len(page.Data) == 0 || next == "" {
			// Never report success for a partial result.
			if received < page.Meta.TotalDocuments && cursor == "" {
				return fmt.Errorf("fetch changes since %s: got %d of %d records and no cursor", date, received, page.Meta.TotalDocuments)
			}
			return nil
		}
		cursor = next
	}
}

type indexPage struct {
	Meta struct {
		NextCursor     string `json:"next_cursor"`
		TotalDocuments int    `json:"total_documents"`
	} `json:"_meta"`
	Data []json.RawMessage `json:"data"`
}

// page fetches one page, retrying rate limits and server errors.
func (c *Client) page(ctx context.Context, date, cursor string) (indexPage, error) {
	for attempt := 1; ; attempt++ {
		req := c.api.IndicesAPI.IndexNistNvd2Get(c.auth(ctx)).LastModStartDate(date).Limit(pageSize)
		if cursor == "" {
			req = req.StartCursor("true")
		} else {
			req = req.Cursor(cursor)
		}
		_, resp, err := req.Execute()

		// Decode the raw body rather than the SDK's typed result, so that
		// every field of each record is preserved.
		if resp != nil && resp.StatusCode == http.StatusOK {
			var page indexPage
			if err = json.NewDecoder(resp.Body).Decode(&page); err == nil {
				return page, nil
			}
		}
		if err == nil {
			err = fmt.Errorf("unexpected response status %s", resp.Status)
		}

		retryable := resp == nil || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if !retryable || attempt == attempts {
			return indexPage{}, apiError(err)
		}
		select {
		case <-ctx.Done():
			return indexPage{}, ctx.Err()
		case <-time.After(time.Duration(attempt) * c.retryDelay):
		}
	}
}

// Backup describes a downloadable copy of the whole index.
type Backup struct {
	URL     string
	SHA256  string
	Created time.Time
}

// LatestBackup returns the newest backup of the index.
func (c *Client) LatestBackup(ctx context.Context) (Backup, error) {
	resp, _, err := c.api.EndpointsAPI.BackupIndexGet(c.auth(ctx), index).Execute()
	if err != nil {
		return Backup{}, fmt.Errorf("find backup: %w", apiError(err))
	}
	data := resp.GetData()
	if len(data) == 0 {
		return Backup{}, errors.New("find backup: none available")
	}
	created, err := time.Parse(time.RFC3339, data[0].GetDateAdded())
	if err != nil {
		return Backup{}, fmt.Errorf("find backup: bad date: %w", err)
	}
	return Backup{URL: data[0].GetUrl(), SHA256: data[0].GetSha256(), Created: created}, nil
}

// Download writes the backup to w and verifies its checksum.
func (c *Client) Download(ctx context.Context, b Backup, w io.Writer) error {
	// The URL is pre-signed: send no token, and keep it out of error messages.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.URL, nil)
	if err != nil {
		return errors.New("download backup: invalid URL")
	}
	resp, err := c.download.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return fmt.Errorf("download backup: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download backup: %s", resp.Status)
	}
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, hash), resp.Body); err != nil {
		return fmt.Errorf("download backup: %w", err)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != b.SHA256 {
		return fmt.Errorf("download backup: checksum mismatch: got %s, want %q", got, b.SHA256)
	}
	return nil
}

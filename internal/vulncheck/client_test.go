package vulncheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/vulncheck-oss/sdk-go-v2/v2"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, string) {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	cfg := sdk.NewConfiguration()
	cfg.Servers = sdk.ServerConfigurations{{URL: server.URL}}
	cfg.OperationServers = nil // otherwise these override Servers
	c := New("secret")
	c.api = sdk.NewAPIClient(cfg)
	c.retryDelay = 0
	return c, server.URL
}

func TestChangedSincePagesAndRetries(t *testing.T) {
	calls := 0
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("Authorization = %q", got)
		}
		q := r.URL.Query()
		if q.Get("lastModStartDate") != "2026-01-09" {
			t.Errorf("query = %v", q)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case calls == 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case q.Get("cursor") == "":
			fmt.Fprint(w, `{"_meta":{"next_cursor":"abc","total_documents":2},"data":[{"id":"CVE-1","extra":1}]}`)
		case calls == 3:
			fmt.Fprint(w, `{"_meta":{"next_cursor":"def"},"data":[{"id":"CVE-2"}]}`)
		default:
			fmt.Fprint(w, `{"_meta":{},"data":[]}`)
		}
	})

	var got []string
	err := c.ChangedSince(context.Background(), time.Date(2026, 1, 9, 23, 0, 0, 0, time.UTC), func(page []json.RawMessage) error {
		for _, raw := range page {
			got = append(got, string(raw))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":"CVE-1","extra":1} {"id":"CVE-2"}`
	if strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestChangedSinceReportsAPIMessage(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		fmt.Fprint(w, `{"errors":["subscription required"]}`)
	})
	err := c.ChangedSince(context.Background(), time.Now(), func([]json.RawMessage) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "subscription required") {
		t.Fatalf("error = %v", err)
	}
}

func TestDownloadVerifiesChecksum(t *testing.T) {
	c, base := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("token sent to download URL")
		}
		fmt.Fprint(w, "hello")
	})
	const sum = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	var buf bytes.Buffer
	if err := c.Download(context.Background(), Backup{URL: base, SHA256: sum}, &buf); err != nil || buf.String() != "hello" {
		t.Fatalf("Download = %q, %v", buf.String(), err)
	}
	if err := c.Download(context.Background(), Backup{URL: base, SHA256: "bad"}, &buf); err == nil {
		t.Fatal("want checksum error")
	}
}

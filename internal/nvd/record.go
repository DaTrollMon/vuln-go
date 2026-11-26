// Package nvd describes the NIST NVD 2.0 records served by VulnCheck.
package nvd

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Record is one CVE: the fields that can be searched, plus the original JSON.
type Record struct {
	ID           string
	Published    string
	LastModified string
	Status       string
	// KEVDate is the date CISA added the CVE to its Known Exploited
	// Vulnerabilities catalog. It is empty if the CVE is not listed.
	KEVDate string
	Raw     json.RawMessage
}

// Parse extracts the searchable fields from the JSON of a single CVE.
func Parse(raw json.RawMessage) (Record, error) {
	var fields struct {
		ID             string `json:"id"`
		Published      string `json:"published"`
		LastModified   string `json:"lastModified"`
		VulnStatus     string `json:"vulnStatus"`
		CISAExploitAdd string `json:"cisaExploitAdd"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Record{}, fmt.Errorf("parse CVE record: %w", err)
	}
	if fields.ID == "" {
		return Record{}, errors.New("parse CVE record: missing id")
	}
	return Record{
		ID:           fields.ID,
		Published:    fields.Published,
		LastModified: fields.LastModified,
		Status:       fields.VulnStatus,
		KEVDate:      fields.CISAExploitAdd,
		Raw:          raw,
	}, nil
}

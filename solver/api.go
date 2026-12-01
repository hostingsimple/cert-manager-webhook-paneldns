package solver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	// recordsPerPage is the largest page GET /zones/{id}/records accepts.
	recordsPerPage = 500
	// maxRecordPages bounds the cleanup scan (500 x 200 = 100 000 records).
	maxRecordPages = 200
	// maxResponseBytes bounds how much of a response body is read.
	maxResponseBytes = 8 << 20
)

// apiClient talks to the PanelDNS v1 API with one token.
type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

type zone struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type record struct {
	ID      int    `json:"id"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

type pageMeta struct {
	Page    int `json:"page"`
	PerPage int `json:"per_page"`
	Total   int `json:"total"`
}

// reasonDuplicateRecord is the "reason" PanelDNS puts on the 422 refusing a
// record the zone already holds, with the existing record's "record_id".
const reasonDuplicateRecord = "duplicate_record"

// apiError is a non-2xx answer from PanelDNS.
type apiError struct {
	Status  int
	Message string
	// Reason and RecordID are PanelDNS's machine-readable refusal, when it
	// sends one ("reason":"duplicate_record" with "record_id").
	Reason   string
	RecordID int
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("PanelDNS API returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("PanelDNS API returned HTTP %d: %s", e.Status, e.Message)
}

func isNotFound(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// findZone walks up fqdn's labels and returns the longest zone PanelDNS holds
// that contains it. fqdn must already be normalised (lower case, no trailing dot).
func (c *apiClient) findZone(fqdn string) (zone, error) {
	labels := strings.Split(fqdn, ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		var envelope struct {
			Data []zone `json:"data"`
		}
		if _, err := c.do(http.MethodGet, "/api/v1/zones?name="+url.QueryEscape(candidate), nil, &envelope); err != nil {
			return zone{}, fmt.Errorf("look up zone %q: %w", candidate, err)
		}
		for _, z := range envelope.Data {
			if strings.EqualFold(strings.TrimSuffix(z.Name, "."), candidate) {
				z.Name = candidate
				return z, nil
			}
		}
	}
	return zone{}, fmt.Errorf("no PanelDNS zone found for %q; check the zone exists and the token's org owns it", fqdn)
}

func (c *apiClient) createRecord(zoneID int, name, content string, ttl int) (int, error) {
	body := map[string]any{"type": "TXT", "name": name, "content": content, "ttl": ttl}
	var envelope struct {
		Data record `json:"data"`
	}
	status, err := c.do(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/records", zoneID), body, &envelope)
	if err != nil {
		if id, ok := c.adoptDuplicate(err, zoneID, content); ok {
			return id, nil
		}
		return 0, err
	}
	if status == http.StatusAccepted {
		// The org's approval workflow queued the write: no record exists yet.
		return 0, errors.New("PanelDNS queued the record for approval (HTTP 202); use a token whose user can write records without approval")
	}
	return envelope.Data.ID, nil
}

// adoptDuplicate returns the record the zone already holds when err is
// PanelDNS's 422 refusing the TXT record as a duplicate. cert-manager calls
// Present again for a challenge it has already presented (a retry after a lost
// response, a webhook restart, another replica), and the record that call
// would create is already there: it is adopted, so CleanUp deletes it.
//
// PanelDNS names a duplicate with "reason":"duplicate_record" and its
// "record_id". Without a reason (older PanelDNS) the zone's records are
// searched for the value: a challenge key is a fresh random digest, so a TXT
// record holding it is the one an earlier Present made, never someone else's.
// Any other 422, and any other status, is not adopted.
func (c *apiClient) adoptDuplicate(err error, zoneID int, content string) (int, bool) {
	var ae *apiError
	if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity {
		return 0, false
	}
	switch ae.Reason {
	case reasonDuplicateRecord:
		if ae.RecordID > 0 {
			return ae.RecordID, true
		}
	case "":
	default:
		return 0, false
	}
	ids, ferr := c.findTXTRecords(zoneID, content)
	if ferr != nil || len(ids) == 0 {
		return 0, false
	}
	return ids[0], true
}

// findTXTRecords pages through the zone's records and returns the IDs of TXT
// records holding content (quoted or not). A challenge key is a fresh SHA-256
// digest, so matching on content alone cannot hit another record.
func (c *apiClient) findTXTRecords(zoneID int, content string) ([]int, error) {
	var ids []int
	for page := 1; page <= maxRecordPages; page++ {
		var envelope struct {
			Data []record `json:"data"`
			Meta pageMeta `json:"meta"`
		}
		path := fmt.Sprintf("/api/v1/zones/%d/records?per_page=%d&page=%d", zoneID, recordsPerPage, page)
		if _, err := c.do(http.MethodGet, path, nil, &envelope); err != nil {
			return nil, err
		}
		for _, r := range envelope.Data {
			if strings.EqualFold(r.Type, "TXT") && unquote(r.Content) == content {
				ids = append(ids, r.ID)
			}
		}
		perPage := envelope.Meta.PerPage
		if perPage <= 0 {
			perPage = recordsPerPage
		}
		if len(envelope.Data) == 0 || len(envelope.Data) < perPage || page*perPage >= envelope.Meta.Total {
			break
		}
	}
	return ids, nil
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func (c *apiClient) deleteRecord(zoneID, recordID int) error {
	status, err := c.do(http.MethodDelete, fmt.Sprintf("/api/v1/zones/%d/records/%d", zoneID, recordID), nil, nil)
	if err != nil {
		return err
	}
	if status == http.StatusAccepted {
		return errors.New("PanelDNS queued the delete for approval (HTTP 202); the TXT record is still published")
	}
	return nil
}

func (c *apiClient) do(method, path string, body, result any) (int, error) {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, c.baseURL+path, reqBody)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cert-manager-webhook-paneldns")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		ae := &apiError{Status: resp.StatusCode, Message: errorMessage(respBody)}
		var refusal struct {
			Reason   string `json:"reason"`
			RecordID int    `json:"record_id"`
		}
		if json.Unmarshal(respBody, &refusal) == nil {
			ae.Reason, ae.RecordID = refusal.Reason, refusal.RecordID
		}
		return resp.StatusCode, ae
	}
	if result != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, result); err != nil {
			return resp.StatusCode, fmt.Errorf("decode PanelDNS response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// errorMessage extracts PanelDNS's {"error"} or Laravel's {"message"} from an
// error body, falling back to a short raw excerpt.
func errorMessage(body []byte) string {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal(body, &e) == nil {
		if e.Error != "" {
			if e.Reason == "token_restricted" {
				return e.Error + " (token_restricted: this API token is limited to certain zones and records; " +
					"create it with the \"ACME DNS-01\" preset for the zone being validated, " +
					"and for the CNAME target zone if the challenge is delegated)"
			}
			return e.Error
		}
		if e.Message != "" {
			return e.Message
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

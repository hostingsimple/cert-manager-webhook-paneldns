package solver

import (
	"fmt"
	"strings"
	"testing"

	acmev1 "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const testNamespace = "certs"

func newTestSolver(t *testing.T, s *stubServer) *PanelDNSSolver {
	t.Helper()
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "paneldns-token", Namespace: testNamespace},
		Data:       map[string][]byte{"token": []byte(s.Token + "\n")},
	})
	sol := New(client)
	sol.HTTPClient = s.Client()
	return sol
}

func challenge(s *stubServer, fqdn, key, extraConfig string) *acmev1.ChallengeRequest {
	cfg := fmt.Sprintf(`{"apiUrl":%q,"apiTokenSecretRef":{"name":"paneldns-token","key":"token"}%s}`, s.URL+"/", extraConfig)
	return &acmev1.ChallengeRequest{
		ResolvedFQDN:      fqdn,
		ResolvedZone:      "example.com.",
		Key:               key,
		ResourceNamespace: testNamespace,
		Config:            &extapi.JSON{Raw: []byte(cfg)},
	}
}

func TestPresentCleanUp_DeletesRememberedRecord(t *testing.T) {
	s := newStub(t, "example.com")
	sol := newTestSolver(t, s)
	ch := challenge(s, "_acme-challenge.example.com.", "key-1", "")

	if err := sol.Present(ch); err != nil {
		t.Fatalf("Present: %v", err)
	}
	txt := s.TXT("example.com", "_acme-challenge")
	if len(txt) != 1 || txt[0].Content != "key-1" || txt[0].TTL != 60 {
		t.Fatalf("unexpected records %+v", txt)
	}
	for _, q := range s.ZoneQueries {
		if strings.HasSuffix(q, ".") {
			t.Errorf("zone lookup sent trailing dot: %q", q)
		}
	}

	if err := sol.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
	if len(s.RecordPages) != 0 {
		t.Errorf("cleanup listed records %v; it should delete the remembered ID", s.RecordPages)
	}
}

// example.com and *.example.com share _acme-challenge.example.com.
func TestPresentCleanUp_WildcardAndApex(t *testing.T) {
	s := newStub(t, "example.com")
	sol := newTestSolver(t, s)
	apex := challenge(s, "_acme-challenge.example.com.", "apex-key", "")
	wild := challenge(s, "_acme-challenge.example.com.", "wild-key", "")

	for _, ch := range []*acmev1.ChallengeRequest{apex, wild} {
		if err := sol.Present(ch); err != nil {
			t.Fatalf("Present %s: %v", ch.Key, err)
		}
	}
	if err := sol.CleanUp(apex); err != nil {
		t.Fatalf("CleanUp apex: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 || got[0].Content != "wild-key" {
		t.Fatalf("after apex cleanup want only wild-key, got %+v", got)
	}
	if err := sol.CleanUp(wild); err != nil {
		t.Fatalf("CleanUp wildcard: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind: %+v", got)
	}
}

// A restarted pod, or another replica, has no memory of the record ID and must
// page through the zone's records (the old code read only the first page).
func TestCleanUp_PagesThroughRecordsAfterRestart(t *testing.T) {
	s := newStub(t, "example.com")
	for i := 0; i < 1200; i++ {
		s.Add("example.com", fmt.Sprintf("_a%04d", i), "TXT", fmt.Sprintf("other-%d", i))
	}
	target := s.Add("example.com", "_acme-challenge", "TXT", "the-key")

	sol := newTestSolver(t, s)
	if err := sol.CleanUp(challenge(s, "_acme-challenge.example.com.", "the-key", "")); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if len(s.Deleted) != 1 || s.Deleted[0] != target {
		t.Fatalf("deleted %v, want [%d]", s.Deleted, target)
	}
	if got := strings.Join(s.RecordPages, ","); got != "1/500,2/500,3/500" {
		t.Errorf("record pages read = %s, want 1/500,2/500,3/500", got)
	}
}

func TestCleanUp_QuotedContentAndMissingRecord(t *testing.T) {
	s := newStub(t, "example.com")
	s.Add("example.com", "_acme-challenge", "TXT", `"quoted-key"`)
	s.Add("example.com", "_acme-challenge", "TXT", "unrelated")
	sol := newTestSolver(t, s)

	if err := sol.CleanUp(challenge(s, "_acme-challenge.example.com.", "quoted-key", "")); err != nil {
		t.Fatalf("CleanUp quoted: %v", err)
	}
	if err := sol.CleanUp(challenge(s, "_acme-challenge.example.com.", "never-created", "")); err != nil {
		t.Fatalf("CleanUp missing: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 || got[0].Content != "unrelated" {
		t.Errorf("want only the unrelated record left, got %+v", got)
	}
}

func TestPresent_LongestZoneAndApex(t *testing.T) {
	s := newStub(t, "example.com", "sub.example.com", "acme-delegate.net")
	sol := newTestSolver(t, s)

	if err := sol.Present(challenge(s, "_acme-challenge.WWW.Sub.Example.com.", "k1", "")); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if got := s.TXT("sub.example.com", "_acme-challenge.www"); len(got) != 1 {
		t.Errorf("want TXT in sub.example.com at _acme-challenge.www, got %+v", got)
	}
	// cnameStrategy: Follow can resolve straight to a zone apex.
	if err := sol.Present(challenge(s, "acme-delegate.net.", "k2", "")); err != nil {
		t.Fatalf("Present apex: %v", err)
	}
	if got := s.TXT("acme-delegate.net", "@"); len(got) != 1 {
		t.Errorf("want TXT at @, got %+v", got)
	}
}

func TestPresent_TTL(t *testing.T) {
	for _, tc := range []struct {
		cfg  string
		want int
	}{{"", 60}, {`,"ttl":300`, 300}, {`,"ttl":10`, 60}, {`,"ttl":999999`, 86400}} {
		s := newStub(t, "example.com")
		sol := newTestSolver(t, s)
		if err := sol.Present(challenge(s, "_acme-challenge.example.com.", "k", tc.cfg)); err != nil {
			t.Fatalf("Present %q: %v", tc.cfg, err)
		}
		if got := s.TXT("example.com", "_acme-challenge")[0].TTL; got != tc.want {
			t.Errorf("config %q: TTL %d, want %d", tc.cfg, got, tc.want)
		}
	}
}

func TestPresent_Errors(t *testing.T) {
	s := newStub(t, "example.com")
	sol := newTestSolver(t, s)

	if err := sol.Present(challenge(s, "_acme-challenge.example.org.", "k", "")); err == nil || !strings.Contains(err.Error(), "no PanelDNS zone") {
		t.Errorf("unknown zone: got %v", err)
	}

	s.QueueWrites = true
	if err := sol.Present(challenge(s, "_acme-challenge.example.com.", "k", "")); err == nil || !strings.Contains(err.Error(), "approval") {
		t.Errorf("approval queue: got %v", err)
	}
	s.QueueWrites = false

	s.RefuseCreate = map[string]any{"error": "Record type TXT is not allowed on this package."}
	if err := sol.Present(challenge(s, "_acme-challenge.example.com.", "k", "")); err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), "not allowed on this package") {
		t.Errorf("refused: want 422 with PanelDNS message, got %v", err)
	}
}

// cert-manager presents a challenge again after a Present whose response was
// lost (the record was created, the webhook never heard back). PanelDNS refuses
// the second create as a duplicate; the solver adopts the record its first
// create made, and CleanUp deletes exactly that one.
func TestPresent_RetryAfterLostResponseAdoptsRecord(t *testing.T) {
	s := newStub(t, "example.com")
	s.LoseNextCreate = true
	sol := newTestSolver(t, s)
	ch := challenge(s, "_acme-challenge.example.com.", "key-1", "")

	if err := sol.Present(ch); err == nil {
		t.Fatal("first Present: want an error for the lost response")
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 {
		t.Fatalf("after the lost response: want the 1 record it created, got %+v", got)
	}
	if err := sol.Present(ch); err != nil {
		t.Fatalf("retried Present: %v", err)
	}
	got := s.TXT("example.com", "_acme-challenge")
	if len(got) != 1 || got[0].Content != "key-1" {
		t.Fatalf("after the retry: want exactly the 1 record, got %+v", got)
	}
	if len(s.RecordPages) != 0 {
		t.Errorf("adopted by record_id, want no record listing, got %v", s.RecordPages)
	}

	if err := sol.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if fmt.Sprint(s.Deleted) != fmt.Sprint([]int{got[0].ID}) {
		t.Errorf("want exactly one DELETE of record %d, got %v", got[0].ID, s.Deleted)
	}
	if left := s.Records(); len(left) != 0 {
		t.Errorf("want no record left, got %+v", left)
	}
}

// Present is called again for a challenge already presented (cert-manager does
// this): before 0.1.1 the second call failed on PanelDNS's duplicate 422.
func TestPresent_TwiceIsIdempotent(t *testing.T) {
	s := newStub(t, "example.com")
	sol := newTestSolver(t, s)
	ch := challenge(s, "_acme-challenge.example.com.", "key-1", "")
	for i := 1; i <= 2; i++ {
		if err := sol.Present(ch); err != nil {
			t.Fatalf("Present %d: %v", i, err)
		}
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 1 {
		t.Fatalf("want 1 record, got %+v", got)
	}
	if err := sol.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if left := s.Records(); len(left) != 0 || len(s.Deleted) != 1 {
		t.Errorf("want one DELETE and nothing left, got deleted %v, left %+v", s.Deleted, left)
	}
}

// PanelDNS before DUP-RECORD-02 sends no reason or record_id: the record is
// found by its value (a fresh solver, as after a webhook restart), and only
// that record is cleaned up.
func TestPresent_RetryAgainstLegacyDuplicateFindsByValue(t *testing.T) {
	s := newStub(t, "example.com")
	s.LegacyDuplicate = true
	s.LoseNextCreate = true
	other := s.Add("example.com", "_acme-challenge", "TXT", "the-other-challenge")
	ch := challenge(s, "_acme-challenge.example.com.", "mine", "")

	if err := newTestSolver(t, s).Present(ch); err == nil {
		t.Fatal("first Present: want an error for the lost response")
	}
	sol := newTestSolver(t, s)
	if err := sol.Present(ch); err != nil {
		t.Fatalf("retried Present: %v", err)
	}
	if len(s.RecordPages) != 1 {
		t.Errorf("want one record listing to find the value, got %v", s.RecordPages)
	}
	if err := sol.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if left := s.Records(); len(left) != 1 || left[0].ID != other {
		t.Errorf("want only the other challenge's record left, got %+v", left)
	}
	if len(s.Deleted) != 1 {
		t.Errorf("want exactly one DELETE, got %v", s.Deleted)
	}
}

func TestPresent_OtherUnprocessableIsAnError(t *testing.T) {
	for name, refusal := range map[string]map[string]any{
		"with another reason": {"error": "Record type TXT is not allowed on this package.", "reason": "type_not_allowed"},
		"without a reason":    {"error": "Record limit reached."},
		// duplicate_record naming no record, and no record holds the value.
		"duplicate without an id": {"error": "This zone already has the record.", "reason": "duplicate_record"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStub(t, "example.com")
			s.RefuseCreate = refusal
			sol := newTestSolver(t, s)
			ch := challenge(s, "_acme-challenge.example.com.", "v", "")
			err := sol.Present(ch)
			if err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), refusal["error"].(string)) {
				t.Fatalf("want the 422 as an error, got %v", err)
			}
			if refusal["reason"] == "type_not_allowed" && len(s.RecordPages) != 0 {
				t.Errorf("another reason: want no record listing, got %v", s.RecordPages)
			}
			if err := sol.CleanUp(ch); err != nil {
				t.Fatalf("CleanUp: %v", err)
			}
			if len(s.Deleted) != 0 {
				t.Errorf("nothing was created, want no DELETE, got %v", s.Deleted)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	s := newStub(t, "example.com")
	sol := newTestSolver(t, s)

	ch := challenge(s, "_acme-challenge.example.com.", "k", "")
	cfg, token, err := sol.loadConfig(ch)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if token != s.Token {
		t.Errorf("token %q, want trimmed %q", token, s.Token)
	}
	if cfg.APIURL != s.URL {
		t.Errorf("apiUrl %q, want trailing slash stripped %q", cfg.APIURL, s.URL)
	}

	for name, raw := range map[string]string{
		"missing secret name": `{"apiTokenSecretRef":{}}`,
		"other namespace":     `{"apiTokenSecretRef":{"name":"paneldns-token","namespace":"kube-system"}}`,
		"missing secret":      `{"apiTokenSecretRef":{"name":"nope"}}`,
		"missing key":         `{"apiTokenSecretRef":{"name":"paneldns-token","key":"nope"}}`,
		"bad url scheme":      `{"apiUrl":"ftp://x","apiTokenSecretRef":{"name":"paneldns-token"}}`,
		"invalid json":        `{`,
	} {
		ch := &acmev1.ChallengeRequest{ResourceNamespace: testNamespace, Config: &extapi.JSON{Raw: []byte(raw)}}
		if _, _, err := sol.loadConfig(ch); err == nil {
			t.Errorf("%s: want error", name)
		}
	}

	// Same namespace spelled out is fine; default key is "token".
	ch = &acmev1.ChallengeRequest{ResourceNamespace: testNamespace, Config: &extapi.JSON{Raw: []byte(`{"apiTokenSecretRef":{"name":"paneldns-token","namespace":"certs"}}`)}}
	cfg, _, err = sol.loadConfig(ch)
	if err != nil {
		t.Fatalf("same-namespace ref: %v", err)
	}
	if cfg.APIURL != defaultAPIURL {
		t.Errorf("default apiUrl %q", cfg.APIURL)
	}
}

func TestBadToken(t *testing.T) {
	s := newStub(t, "example.com")
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "paneldns-token", Namespace: testNamespace},
		Data:       map[string][]byte{"token": []byte("1|pdns_wrong")},
	})
	sol := New(client)
	sol.HTTPClient = s.Client()
	err := sol.Present(challenge(s, "_acme-challenge.example.com.", "k", ""))
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401, got %v", err)
	}
}

// A 404 on the remembered ID (a zone sync may store the record under a new ID)
// must fall back to the value search, not report success.
func TestCleanUp_StaleRememberedIDFallsBackToValue(t *testing.T) {
	s := newStub(t, "example.com")
	sol := newTestSolver(t, s)
	ch := challenge(s, "_acme-challenge.example.com.", "key-1", "")
	if err := sol.Present(ch); err != nil {
		t.Fatalf("Present: %v", err)
	}
	k := cacheKey("_acme-challenge.example.com", "key-1")
	c := sol.recordIDs[k]
	c.recordID = 999999
	sol.recordIDs[k] = c

	if err := sol.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if got := s.TXT("example.com", "_acme-challenge"); len(got) != 0 {
		t.Errorf("TXT left behind after stale-ID cleanup: %+v", got)
	}
}

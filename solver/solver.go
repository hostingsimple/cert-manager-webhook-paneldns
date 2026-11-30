// Package solver implements a cert-manager DNS-01 webhook solver for PanelDNS.
package solver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	acmev1 "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	defaultAPIURL   = "https://app.paneldns.com"
	defaultTokenKey = "token"
	defaultTTL      = 60
	// PanelDNS rejects a record TTL outside 60-86400 seconds with 422.
	minTTL = 60
	maxTTL = 86400
)

// solverConfig is the per-issuer configuration decoded from ChallengeRequest.Config
// (issuer.spec.acme.solvers[].dns01.webhook.config).
type solverConfig struct {
	APIURL            string            `json:"apiUrl"`
	APITokenSecretRef secretKeySelector `json:"apiTokenSecretRef"`
	TTL               int               `json:"ttl"`
}

type secretKeySelector struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	// Namespace is accepted only when it names the challenge's own resource
	// namespace: the webhook can read Secrets cluster-wide, so honouring any
	// other namespace would let an Issuer read another namespace's Secrets.
	Namespace string `json:"namespace"`
}

// PanelDNSSolver implements webhook.Solver for PanelDNS.
type PanelDNSSolver struct {
	client kubernetes.Interface

	// HTTPClient is used for PanelDNS API calls; nil means a 30-second-timeout client.
	HTTPClient *http.Client

	// recordIDs remembers the record each Present created, keyed by FQDN and
	// value, so CleanUp deletes exactly that record. example.com and
	// *.example.com share an FQDN but never a value.
	mu        sync.Mutex
	recordIDs map[string]createdRecord
}

type createdRecord struct {
	apiURL   string
	zoneID   int
	recordID int
}

// New returns a solver that reads API tokens with the given Kubernetes client.
// Initialize replaces the client when cert-manager starts the webhook.
func New(client kubernetes.Interface) *PanelDNSSolver {
	return &PanelDNSSolver{client: client}
}

// Name returns the solver name referenced by issuers (webhook.solverName).
func (s *PanelDNSSolver) Name() string {
	return "paneldns"
}

// Initialize wires up the Kubernetes client for secret lookups.
func (s *PanelDNSSolver) Initialize(kubeClientConfig *rest.Config, _ <-chan struct{}) error {
	cl, err := kubernetes.NewForConfig(kubeClientConfig)
	if err != nil {
		return fmt.Errorf("paneldns: failed to create Kubernetes client: %w", err)
	}
	s.client = cl
	return nil
}

// Present creates the TXT record at ch.ResolvedFQDN (cert-manager has already
// followed any CNAME when the issuer sets cnameStrategy: Follow).
func (s *PanelDNSSolver) Present(ch *acmev1.ChallengeRequest) error {
	cfg, token, err := s.loadConfig(ch)
	if err != nil {
		return err
	}
	api := s.api(cfg.APIURL, token)
	fqdn := normaliseFQDN(ch.ResolvedFQDN)

	z, err := api.findZone(fqdn)
	if err != nil {
		return fmt.Errorf("paneldns: %w", err)
	}
	id, err := api.createRecord(z.ID, recordName(fqdn, z.Name), ch.Key, cfg.TTL)
	if err != nil {
		return fmt.Errorf("paneldns: create TXT record %q in zone %q: %w", fqdn, z.Name, err)
	}

	s.mu.Lock()
	if s.recordIDs == nil {
		s.recordIDs = map[string]createdRecord{}
	}
	s.recordIDs[cacheKey(fqdn, ch.Key)] = createdRecord{apiURL: cfg.APIURL, zoneID: z.ID, recordID: id}
	s.mu.Unlock()
	return nil
}

// CleanUp removes the TXT record Present created. It deletes the remembered
// record ID; after a restart, or on another replica, it finds the record by
// value, reading every page of the zone's records.
func (s *PanelDNSSolver) CleanUp(ch *acmev1.ChallengeRequest) error {
	cfg, token, err := s.loadConfig(ch)
	if err != nil {
		return err
	}
	api := s.api(cfg.APIURL, token)
	fqdn := normaliseFQDN(ch.ResolvedFQDN)
	key := cacheKey(fqdn, ch.Key)

	s.mu.Lock()
	created, ok := s.recordIDs[key]
	s.mu.Unlock()

	if ok && created.apiURL == cfg.APIURL && created.recordID > 0 {
		err := api.deleteRecord(created.zoneID, created.recordID)
		if err == nil {
			s.forget(key)
			return nil
		}
		if !isNotFound(err) {
			return fmt.Errorf("paneldns: delete record %d: %w", created.recordID, err)
		}
		// 404: that ID is gone, but a zone sync may have stored the record
		// under a new ID, so look for it by value below.
	}

	z, err := api.findZone(fqdn)
	if err != nil {
		return fmt.Errorf("paneldns: %w", err)
	}
	ids, err := api.findTXTRecords(z.ID, ch.Key)
	if err != nil {
		return fmt.Errorf("paneldns: %w", err)
	}
	for _, id := range ids {
		if err := api.deleteRecord(z.ID, id); err != nil && !isNotFound(err) {
			return fmt.Errorf("paneldns: delete record %d: %w", id, err)
		}
	}
	s.forget(key)
	return nil
}

func (s *PanelDNSSolver) forget(key string) {
	s.mu.Lock()
	delete(s.recordIDs, key)
	s.mu.Unlock()
}

func (s *PanelDNSSolver) api(apiURL, token string) *apiClient {
	hc := s.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &apiClient{baseURL: apiURL, token: token, http: hc}
}

// loadConfig decodes the solver config and reads the API token from a Secret
// in the challenge's resource namespace (the Issuer's namespace, or
// cert-manager's cluster resource namespace for a ClusterIssuer).
func (s *PanelDNSSolver) loadConfig(ch *acmev1.ChallengeRequest) (*solverConfig, string, error) {
	cfg := &solverConfig{}
	if ch.Config != nil && len(ch.Config.Raw) > 0 {
		if err := json.Unmarshal(ch.Config.Raw, cfg); err != nil {
			return nil, "", fmt.Errorf("paneldns: failed to decode solver config: %w", err)
		}
	}
	if cfg.APIURL == "" {
		cfg.APIURL = defaultAPIURL
	}
	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	if !strings.HasPrefix(cfg.APIURL, "https://") && !strings.HasPrefix(cfg.APIURL, "http://") {
		return nil, "", fmt.Errorf("paneldns: apiUrl must start with https:// (got %q)", cfg.APIURL)
	}
	cfg.TTL = clampTTL(cfg.TTL)

	ref := cfg.APITokenSecretRef
	if ref.Name == "" {
		return nil, "", errors.New("paneldns: apiTokenSecretRef.name is required in the solver config")
	}
	key := ref.Key
	if key == "" {
		key = defaultTokenKey
	}
	if s.client == nil {
		return nil, "", errors.New("paneldns: solver not initialised")
	}
	ns := ch.ResourceNamespace
	if ref.Namespace != "" && ref.Namespace != ns {
		return nil, "", fmt.Errorf("paneldns: apiTokenSecretRef.namespace %q is not allowed; the Secret must be in %q (the Issuer's namespace, or cert-manager's cluster resource namespace for a ClusterIssuer)", ref.Namespace, ns)
	}

	secret, err := s.client.CoreV1().Secrets(ns).Get(context.Background(), ref.Name, metav1.GetOptions{})
	if err != nil {
		return nil, "", fmt.Errorf("paneldns: failed to get secret %s/%s: %w", ns, ref.Name, err)
	}
	tokenBytes, ok := secret.Data[key]
	if !ok {
		return nil, "", fmt.Errorf("paneldns: key %q not found in secret %s/%s", key, ns, ref.Name)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return nil, "", fmt.Errorf("paneldns: key %q in secret %s/%s is empty", key, ns, ref.Name)
	}
	return cfg, token, nil
}

func clampTTL(ttl int) int {
	switch {
	case ttl == 0:
		return defaultTTL
	case ttl < minTTL:
		return minTTL
	case ttl > maxTTL:
		return maxTTL
	default:
		return ttl
	}
}

// normaliseFQDN lower-cases the name and strips trailing dots: PanelDNS
// matches ?name= exactly and stores names without the root dot.
func normaliseFQDN(fqdn string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(fqdn), "."))
}

func cacheKey(fqdn, value string) string {
	return fqdn + "|" + value
}

// recordName returns fqdn relative to zone, or "@" for the apex.
func recordName(fqdn, zone string) string {
	if fqdn == zone {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}

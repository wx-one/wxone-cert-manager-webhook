package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	webhookapi "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type wx1Solver struct {
	kube   kubernetes.Interface
	authMu sync.Mutex
	// login cookies by host + credentials: a rotated Secret (or an issuer
	// with other credentials) gets its own login instead of a cookie of the
	// identity before it
	auth map[string]authEntry
}

type authEntry struct {
	cookie    string
	expiresAt time.Time
}

func (s *wx1Solver) Name() string {
	return "wx1"
}

type secretRef struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	UsernameKey string `json:"usernameKey"`
	PasswordKey string `json:"passwordKey"`
}

type solverConfig struct {
	Host          string    `json:"host"`
	ProjectID     string    `json:"projectId"`
	ZoneID        string    `json:"zoneId"`
	AuthCacheTTL  string    `json:"authCacheTTL"`
	AuthSecretRef secretRef `json:"authSecretRef"`
}

func (s *wx1Solver) Initialize(cfg *rest.Config, _ <-chan struct{}) error {
	c, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	s.kube = c
	return nil
}

// tenant the login hashes the password with (as the console does)
const tenant = "wizardtales.com"

func (s *wx1Solver) Present(ch *webhookapi.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config, ch.ResourceNamespace)
	if err != nil {
		return err
	}
	return s.withClient(cfg, func(cli *wxOneClient) error {
		projectID, zone, relName, err := s.locate(cli, cfg, ch.ResolvedFQDN)
		if err != nil {
			return err
		}
		return cli.EnsureTXT(context.Background(), projectID, zone.ID, relName, 60, ch.Key)
	})
}

func (s *wx1Solver) CleanUp(ch *webhookapi.ChallengeRequest) error {
	if strings.TrimSuffix(ch.ResolvedFQDN, ".") == "" {
		return nil
	}
	cfg, err := loadConfig(ch.Config, ch.ResourceNamespace)
	if err != nil {
		return err
	}
	return s.withClient(cfg, func(cli *wxOneClient) error {
		projectID, zone, relName, err := s.locate(cli, cfg, ch.ResolvedFQDN)
		if err != nil {
			return err
		}
		return cli.RemoveTXT(context.Background(), projectID, zone.ID, relName, ch.Key)
	})
}

// locate finds the project, the zone holding the challenge name (the one
// configured, or the project's zone with the longest matching suffix) and
// the record name relative to it.
func (s *wx1Solver) locate(cli *wxOneClient, cfg *solverConfig, resolvedFQDN string) (string, domainZone, string, error) {
	fqdn := strings.TrimSuffix(resolvedFQDN, ".")
	if fqdn == "" {
		return "", domainZone{}, "", fmt.Errorf("empty ResolvedFQDN")
	}
	projectID, err := resolveProjectID(cli, cfg.ProjectID)
	if err != nil {
		return "", domainZone{}, "", err
	}
	var zone domainZone
	if cfg.ZoneID != "" {
		zone, err = cli.GetDomainZone(context.Background(), projectID, cfg.ZoneID)
		if err != nil {
			return "", domainZone{}, "", err
		}
	} else {
		zones, err := cli.GetDomainZones(context.Background(), projectID)
		if err != nil {
			return "", domainZone{}, "", err
		}
		m := matchZone(fqdn, zones)
		if m == nil {
			return "", domainZone{}, "", fmt.Errorf("no matching zone found for %s", fqdn)
		}
		zone = *m
	}
	relName, err := relativeRecordName(fqdn, zone.Domain)
	if err != nil {
		return "", domainZone{}, "", err
	}
	return projectID, zone, relName, nil
}

// matchZone is the zone with the longest suffix of name (sub.example.com
// before example.com when a project has both).
func matchZone(name string, zones []domainZone) *domainZone {
	var best *domainZone
	for i, z := range zones {
		d := strings.TrimSuffix(strings.ToLower(z.Domain), ".")
		if d == "" {
			continue
		}
		n := strings.ToLower(name)
		if n == d || strings.HasSuffix(n, "."+d) {
			if best == nil || len(d) > len(strings.TrimSuffix(best.Domain, ".")) {
				best = &zones[i]
			}
		}
	}
	return best
}

func loadConfig(cfgJSON *apiextensionsv1.JSON, fallbackNS string) (*solverConfig, error) {
	if cfgJSON == nil || len(cfgJSON.Raw) == 0 {
		return nil, fmt.Errorf("missing solver config")
	}

	var cfg solverConfig
	if err := json.Unmarshal(cfgJSON.Raw, &cfg); err != nil {
		return nil, err
	}

	if cfg.Host == "" {
		return nil, fmt.Errorf("host is required")
	}

	if cfg.AuthSecretRef.Name == "" {
		return nil, fmt.Errorf("authSecretRef.name is required")
	}
	if cfg.AuthSecretRef.Namespace == "" {
		cfg.AuthSecretRef.Namespace = fallbackNS
		if cfg.AuthSecretRef.Namespace == "" {
			cfg.AuthSecretRef.Namespace = "cert-manager"
		}
	}
	if cfg.AuthSecretRef.UsernameKey == "" {
		cfg.AuthSecretRef.UsernameKey = "username"
	}
	if cfg.AuthSecretRef.PasswordKey == "" {
		cfg.AuthSecretRef.PasswordKey = "password"
	}
	if cfg.AuthCacheTTL == "" {
		cfg.AuthCacheTTL = "4h"
	}

	return &cfg, nil
}

func parseAuthCacheTTL(v string) (time.Duration, error) {
	if v == "" {
		v = "4h"
	}
	ttl, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid authCacheTTL: %w", err)
	}
	if ttl <= 0 {
		return 0, fmt.Errorf("authCacheTTL must be greater than 0")
	}
	return ttl, nil
}

func authKey(host, tenant, username, password string) string {
	h := sha256.Sum256([]byte(host + "\x00" + tenant + "\x00" + username + "\x00" + password))
	return hex.EncodeToString(h[:])
}

func (s *wx1Solver) authedClient(ctx context.Context, host, tenant, username, password string, ttl time.Duration) (*wxOneClient, error) {
	s.authMu.Lock()
	defer s.authMu.Unlock()

	key := authKey(host, tenant, username, password)
	if e, ok := s.auth[key]; ok && time.Now().Before(e.expiresAt) {
		cli := newWxOneClient(host, tenant)
		cli.cookie = e.cookie
		return cli, nil
	}

	cli := newWxOneClient(host, tenant)
	if err := cli.Login(ctx, username, password); err != nil {
		return nil, err
	}
	// only the current credentials are kept: after a rotation the cookie of
	// the old identity is dropped with the next login
	s.auth = map[string]authEntry{key: {cookie: cli.cookie, expiresAt: time.Now().Add(ttl)}}
	return cli, nil
}

// forgetAuth drops a cookie the API no longer accepts.
func (s *wx1Solver) forgetAuth(host, tenant, username, password string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	delete(s.auth, authKey(host, tenant, username, password))
}

// withClient runs fn with a logged-in client for the issuer's config; the
// credentials are read from the Secret on every call, and a session the API
// refuses is replaced by a new login once.
func (s *wx1Solver) withClient(cfg *solverConfig, fn func(*wxOneClient) error) error {
	username, password, err := s.readCreds(cfg.AuthSecretRef)
	if err != nil {
		return err
	}
	ttl, err := parseAuthCacheTTL(cfg.AuthCacheTTL)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		cli, err := s.authedClient(context.Background(), cfg.Host, tenant, username, password, ttl)
		if err != nil {
			return err
		}
		err = fn(cli)
		if attempt == 0 && errors.Is(err, errUnauthorized) {
			s.forgetAuth(cfg.Host, tenant, username, password)
			continue
		}
		return err
	}
}

func resolveProjectID(cli *wxOneClient, projectID string) (string, error) {
	if projectID != "" {
		return projectID, nil
	}

	proj, err := cli.GetDefaultProject(context.Background())
	if err != nil {
		return "", err
	}
	return proj.ID, nil
}

func relativeRecordName(fqdn, zoneDomain string) (string, error) {
	if zoneDomain == "" {
		return "", fmt.Errorf("zone domain is required")
	}
	base := strings.TrimSuffix(fqdn, ".")
	suffix := "." + strings.TrimSuffix(zoneDomain, ".")
	if base == strings.TrimSuffix(zoneDomain, ".") {
		return "", nil
	}
	if !strings.HasSuffix(base, suffix) {
		return "", fmt.Errorf("%s is not under zone %s", fqdn, zoneDomain)
	}
	name := strings.TrimSuffix(base, suffix)
	return strings.TrimSuffix(name, "."), nil
}

func (s *wx1Solver) readCreds(ref secretRef) (string, string, error) {
	sec, err := s.kube.CoreV1().Secrets(ref.Namespace).Get(
		context.Background(),
		ref.Name,
		metav1.GetOptions{},
	)
	if err != nil {
		return "", "", err
	}

	u := strings.TrimSpace(string(sec.Data[ref.UsernameKey]))
	p := string(sec.Data[ref.PasswordKey])

	if u == "" || p == "" {
		return "", "", fmt.Errorf("missing username/password in secret")
	}
	return u, p, nil
}

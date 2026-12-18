package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	webhookapi "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	testProject = "11111111-1111-1111-1111-111111111111"
	zoneApex    = "22222222-2222-2222-2222-222222222222"
	zoneSub     = "33333333-3333-3333-3333-333333333333"
)

// fakeAPI behaves like the gateway + inventory for the calls the solver
// makes: login with a cookie per identity, zones of one project, record sets
// with the inventory's semantics (upsert add:true appends, add:false
// replaces; delete removes only the listed values, the set when none is
// left).
type fakeAPI struct {
	mu      sync.Mutex
	valid   map[string]bool // username -> may log in
	cookies map[string]string
	logins  map[string]int
	records map[string]map[string][]string // zoneId -> name|type -> values
	ttl     map[string]int
	zones   []domainZone
	calls   []string
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{
		valid:   map[string]bool{"key-1": true},
		cookies: map[string]string{},
		logins:  map[string]int{},
		records: map[string]map[string][]string{zoneApex: {}, zoneSub: {}},
		ttl:     map[string]int{},
		zones:   []domainZone{{ID: zoneApex, Domain: "example.com"}, {ID: zoneSub, Domain: "dev.example.com"}},
	}
}

func (f *fakeAPI) revoke(user string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.valid, user)
	for c, u := range f.cookies {
		if u == user {
			delete(f.cookies, c)
		}
	}
}

func (f *fakeAPI) values(zone, name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := append([]string(nil), f.records[zone][name+"|TXT"]...)
	sort.Strings(v)
	return v
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/challenge":
		_ = json.NewEncoder(w).Encode(map[string]any{"salt": "s", "challenge": "c", "date": "d", "rounds": 2})
	case "/login":
		user, _ := body["username"].(string)
		if !f.valid[user] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.logins[user]++
		cookie := fmt.Sprintf("c-%s-%d", user, f.logins[user])
		f.cookies[cookie] = user
		http.SetCookie(w, &http.Cookie{Name: "session", Value: cookie, Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"statusCode": 200})
	case "/graphql":
		c, err := r.Cookie("session")
		if err != nil || f.cookies[c.Value] == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"statusCode":401}`))
			return
		}
		q, _ := body["query"].(string)
		vars, _ := body["variables"].(map[string]any)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": f.graphql(q, vars)})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeAPI) graphql(q string, v map[string]any) map[string]any {
	str := func(k string) string { s, _ := v[k].(string); return s }
	list := func(k string) []string {
		var out []string
		for _, x := range v[k].([]any) {
			out = append(out, x.(string))
		}
		return out
	}
	ok := func(msg any) map[string]any { return map[string]any{"code": 200, "msg": msg} }
	switch {
	case strings.Contains(q, "getDomainZones("):
		f.calls = append(f.calls, "zones")
		return map[string]any{"getDomainZones": ok(f.zones)}
	case strings.Contains(q, "getDomainZone("):
		for _, z := range f.zones {
			if z.ID == str("id") {
				return map[string]any{"getDomainZone": ok(z)}
			}
		}
		return map[string]any{"getDomainZone": map[string]any{"code": 404, "err": "Domain zone not found"}}
	case strings.Contains(q, "getDomainZoneRecords("):
		var out []rrset
		for key, vals := range f.records[str("zoneId")] {
			p := strings.SplitN(key, "|", 2)
			out = append(out, rrset{Name: p[0], Type: p[1], TTL: f.ttl[key], Records: vals})
		}
		return map[string]any{"getDomainZoneRecords": ok(out)}
	case strings.Contains(q, "upsertDomainZoneRRset("):
		key := str("name") + "|TXT"
		add, _ := v["add"].(bool)
		f.calls = append(f.calls, fmt.Sprintf("upsert add=%v %s %v", add, str("name"), list("records")))
		zone := f.records[str("zoneId")]
		if !add {
			zone[key] = nil
		}
		zone[key] = append(zone[key], list("records")...)
		f.ttl[key] = int(v["ttl"].(float64))
		return map[string]any{"upsertDomainZoneRRset": ok(nil)}
	case strings.Contains(q, "deleteDomainZoneRRset("):
		key := str("name") + "|" + str("type")
		f.calls = append(f.calls, fmt.Sprintf("delete %s %v", str("name"), list("records")))
		zone := f.records[str("zoneId")]
		drop := map[string]bool{}
		for _, x := range list("records") {
			drop[x] = true
		}
		var keep []string
		for _, x := range zone[key] {
			if len(drop) > 0 && !drop[x] {
				keep = append(keep, x)
			}
		}
		if len(keep) == 0 {
			delete(zone, key)
		} else {
			zone[key] = keep
		}
		return map[string]any{"deleteDomainZoneRRset": ok(nil)}
	}
	return map[string]any{}
}

func newTestSolver(t *testing.T, api *fakeAPI) (*wx1Solver, *fake.Clientset, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	kube := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "wx-one-dns", Namespace: "cert-manager"},
		Data:       map[string][]byte{"username": []byte("key-1"), "password": []byte("secret-1")},
	})
	return &wx1Solver{kube: kube}, kube, srv
}

func challenge(t *testing.T, host, fqdn, key string) *webhookapi.ChallengeRequest {
	t.Helper()
	cfg, _ := json.Marshal(map[string]any{
		"host":          host,
		"projectId":     testProject,
		"authSecretRef": map[string]string{"name": "wx-one-dns"},
	})
	return &webhookapi.ChallengeRequest{
		ResolvedFQDN:      fqdn,
		Key:               key,
		ResourceNamespace: "cert-manager",
		Config:            &apiextensionsv1.JSON{Raw: cfg},
	}
}

func TestWildcardAndApexValuesCoexist(t *testing.T) {
	api := newFakeAPI()
	s, _, srv := newTestSolver(t, api)

	// cert-manager presents both challenges of *.example.com + example.com
	// for the same name at the same time
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, key := range []string{"token-wildcard", "token-apex"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			errs <- s.Present(challenge(t, srv.URL, "_acme-challenge.example.com.", key))
		}(key)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := api.values(zoneApex, "_acme-challenge"); strings.Join(got, ",") != "token-apex,token-wildcard" {
		t.Fatalf("both values must be there, got %v", got)
	}

	// presenting again does not add a second copy
	if err := s.Present(challenge(t, srv.URL, "_acme-challenge.example.com.", "token-apex")); err != nil {
		t.Fatal(err)
	}
	if got := api.values(zoneApex, "_acme-challenge"); len(got) != 2 {
		t.Fatalf("Present must be idempotent, got %v", got)
	}
}

func TestCleanUpRemovesOnlyItsValue(t *testing.T) {
	api := newFakeAPI()
	s, _, srv := newTestSolver(t, api)
	for _, key := range []string{"a", "b"} {
		if err := s.Present(challenge(t, srv.URL, "_acme-challenge.example.com.", key)); err != nil {
			t.Fatal(err)
		}
	}
	// a value someone else put there (e.g. a manual record) is not touched
	api.records[zoneApex]["_acme-challenge|TXT"] = append(api.records[zoneApex]["_acme-challenge|TXT"], "\"manual\"")

	if err := s.CleanUp(challenge(t, srv.URL, "_acme-challenge.example.com.", "a")); err != nil {
		t.Fatal(err)
	}
	if got := api.values(zoneApex, "_acme-challenge"); strings.Join(got, ",") != "\"manual\",b" {
		t.Fatalf("only a must be gone, got %v", got)
	}
	// cleaning up a value that is not there changes nothing
	n := len(api.calls)
	if err := s.CleanUp(challenge(t, srv.URL, "_acme-challenge.example.com.", "a")); err != nil {
		t.Fatal(err)
	}
	for _, c := range api.calls[n:] {
		if strings.HasPrefix(c, "delete") || strings.HasPrefix(c, "upsert") {
			t.Fatalf("no write expected, got %s", c)
		}
	}
	if err := s.CleanUp(challenge(t, srv.URL, "_acme-challenge.example.com.", "b")); err != nil {
		t.Fatal(err)
	}
	if got := api.values(zoneApex, "_acme-challenge"); strings.Join(got, ",") != "\"manual\"" {
		t.Fatalf("got %v", got)
	}
	for _, c := range api.calls {
		if strings.HasPrefix(c, "upsert add=false") {
			t.Fatalf("the record set must never be replaced as a whole: %s", c)
		}
	}
}

func TestLongestZoneWins(t *testing.T) {
	api := newFakeAPI()
	s, _, srv := newTestSolver(t, api)
	if err := s.Present(challenge(t, srv.URL, "_acme-challenge.app.dev.example.com.", "k")); err != nil {
		t.Fatal(err)
	}
	if got := api.values(zoneSub, "_acme-challenge.app"); len(got) != 1 {
		t.Fatalf("record must be in dev.example.com, got %v", got)
	}
	if got := api.values(zoneApex, "_acme-challenge.app.dev"); len(got) != 0 {
		t.Fatalf("record must not be in example.com, got %v", got)
	}
}

func TestRotatedCredentialsAreUsedWithoutRestart(t *testing.T) {
	api := newFakeAPI()
	s, kube, srv := newTestSolver(t, api)
	if err := s.Present(challenge(t, srv.URL, "_acme-challenge.example.com.", "one")); err != nil {
		t.Fatal(err)
	}

	// automation rotates: new identity into the Secret, old one revoked
	api.mu.Lock()
	api.valid["key-2"] = true
	api.mu.Unlock()
	sec, _ := kube.CoreV1().Secrets("cert-manager").Get(context.Background(), "wx-one-dns", metav1.GetOptions{})
	sec.Data = map[string][]byte{"username": []byte("key-2"), "password": []byte("secret-2")}
	if _, err := kube.CoreV1().Secrets("cert-manager").Update(context.Background(), sec, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	api.revoke("key-1")

	if err := s.Present(challenge(t, srv.URL, "_acme-challenge.example.com.", "two")); err != nil {
		t.Fatalf("rotated credentials must work at once: %v", err)
	}
	if api.logins["key-2"] != 1 {
		t.Fatalf("expected one login with the new key, got %d", api.logins["key-2"])
	}
}

func TestExpiredSessionLogsInAgain(t *testing.T) {
	api := newFakeAPI()
	s, _, srv := newTestSolver(t, api)
	if err := s.Present(challenge(t, srv.URL, "_acme-challenge.example.com.", "one")); err != nil {
		t.Fatal(err)
	}
	// the gateway forgets the session (expired), the identity stays valid
	api.mu.Lock()
	api.cookies = map[string]string{}
	api.mu.Unlock()
	if err := s.CleanUp(challenge(t, srv.URL, "_acme-challenge.example.com.", "one")); err != nil {
		t.Fatalf("a refused session must be replaced by a new login: %v", err)
	}
	if api.logins["key-1"] != 2 {
		t.Fatalf("expected a second login, got %d", api.logins["key-1"])
	}
}

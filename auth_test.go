package main

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// testHash returns a bcrypt hash of password at the minimum cost, which keeps
// the tests fast. Production hashes use bcrypt.DefaultCost.
func testHash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hashing test password: %v", err)
	}
	return string(h)
}

func basicAuth(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func newTestAuthenticator(t *testing.T) *Authenticator {
	t.Helper()
	return NewAuthenticator(map[string]UserConfig{
		"alice": {PasswordHash: testHash(t, "correct horse")},
		"bob":   {PasswordHash: testHash(t, "battery staple")},
		"carol": {PasswordHash: testHash(t, "pass:with:colons")},
		// A config typo should lock the user out, not let anyone in.
		"broken": {PasswordHash: "not-a-bcrypt-hash"},
	})
}

func TestAuthenticate(t *testing.T) {
	a := newTestAuthenticator(t)

	tests := []struct {
		name     string
		header   string // Proxy-Authorization value; empty means not set
		wantUser string
		wantOK   bool
	}{
		{"valid credentials", basicAuth("alice", "correct horse"), "alice", true},
		{"second user", basicAuth("bob", "battery staple"), "bob", true},
		{"password containing colons", basicAuth("carol", "pass:with:colons"), "carol", true},

		{"missing header", "", "", false},
		{"wrong password", basicAuth("alice", "wrong"), "", false},
		{"empty password", basicAuth("alice", ""), "", false},
		{"password with trailing space", basicAuth("alice", "correct horse "), "", false},
		{"password prefix only", basicAuth("alice", "correct"), "", false},
		{"another user's password", basicAuth("alice", "battery staple"), "", false},
		{"unknown user", basicAuth("mallory", "correct horse"), "", false},
		{"username is case sensitive", basicAuth("Alice", "correct horse"), "", false},
		{"empty username", basicAuth("", "correct horse"), "", false},
		{"user with malformed stored hash", basicAuth("broken", "anything"), "", false},

		{"non-Basic scheme", "Bearer " + base64.StdEncoding.EncodeToString([]byte("alice:correct horse")), "", false},
		{"scheme only", "Basic", "", false},
		{"scheme and space only", "Basic ", "", false},
		{"invalid base64", "Basic !!!not-base64!!!", "", false},
		{"no colon separator", "Basic " + base64.StdEncoding.EncodeToString([]byte("alicecorrect horse")), "", false},
		{"raw credentials without base64", "Basic alice:correct horse", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			if tt.header != "" {
				r.Header.Set("Proxy-Authorization", tt.header)
			}

			user, ok := a.Authenticate(r)
			if ok != tt.wantOK || user != tt.wantUser {
				t.Errorf("Authenticate() = (%q, %v), want (%q, %v)", user, ok, tt.wantUser, tt.wantOK)
			}
		})
	}
}

func TestAuthenticateIgnoresAuthorizationHeader(t *testing.T) {
	// Credentials meant for the origin server must not authenticate the
	// client to the proxy.
	a := newTestAuthenticator(t)
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Authorization", basicAuth("alice", "correct horse"))

	if user, ok := a.Authenticate(r); ok {
		t.Errorf("Authenticate() accepted credentials from the Authorization header as user %q", user)
	}
}

func TestAuthenticateWithNoUsers(t *testing.T) {
	a := NewAuthenticator(nil)
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Proxy-Authorization", basicAuth("alice", "correct horse"))

	if user, ok := a.Authenticate(r); ok {
		t.Errorf("Authenticate() with no configured users accepted %q", user)
	}
}

func TestRequireAuth(t *testing.T) {
	w := httptest.NewRecorder()
	RequireAuth(w)

	if w.Code != http.StatusProxyAuthRequired {
		t.Errorf("status = %d, want %d", w.Code, http.StatusProxyAuthRequired)
	}
	if got, want := w.Header().Get("Proxy-Authenticate"), `Basic realm="Prism"`; got != want {
		t.Errorf("Proxy-Authenticate = %q, want %q", got, want)
	}
}

func newTestProxy(t *testing.T) (*ProxyHandler, string) {
	t.Helper()
	dir := t.TempDir()
	logger, err := NewUserLogger(dir, nil)
	if err != nil {
		t.Fatalf("NewUserLogger: %v", err)
	}
	t.Cleanup(func() { logger.Close() })
	return NewProxyHandler(newTestAuthenticator(t), logger), dir
}

func TestProxyRejectsUnauthenticatedRequests(t *testing.T) {
	tests := []struct {
		name   string
		method string
		target string
		header string
	}{
		{"HTTP without credentials", http.MethodGet, "http://example.com/", ""},
		{"HTTP with wrong password", http.MethodGet, "http://example.com/", basicAuth("alice", "wrong")},
		{"CONNECT without credentials", http.MethodConnect, "example.com:443", ""},
		{"CONNECT with wrong password", http.MethodConnect, "example.com:443", basicAuth("alice", "wrong")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, logDir := newTestProxy(t)

			r := httptest.NewRequest(tt.method, tt.target, nil)
			if tt.header != "" {
				r.Header.Set("Proxy-Authorization", tt.header)
			}
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)

			if w.Code != http.StatusProxyAuthRequired {
				t.Errorf("status = %d, want %d", w.Code, http.StatusProxyAuthRequired)
			}
			if w.Header().Get("Proxy-Authenticate") == "" {
				t.Error("missing Proxy-Authenticate header on 407 response")
			}

			// Rejected requests are neither forwarded nor logged.
			entries, err := os.ReadDir(logDir)
			if err != nil {
				t.Fatalf("reading log dir: %v", err)
			}
			if len(entries) != 0 {
				t.Errorf("rejected request was logged: found %d file(s) in log dir", len(entries))
			}
		})
	}
}

func TestProxyDoesNotForwardProxyCredentials(t *testing.T) {
	// The upstream runs on loopback, so this test makes no external calls.
	var gotHeader http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	p, _ := newTestProxy(t)
	r := httptest.NewRequest(http.MethodGet, upstream.URL+"/resource", nil)
	r.Header.Set("Proxy-Authorization", basicAuth("alice", "correct horse"))
	r.Header.Set("Proxy-Connection", "keep-alive")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (body: %q)", w.Code, http.StatusNoContent, w.Body.String())
	}
	if gotHeader == nil {
		t.Fatal("request never reached the upstream server")
	}
	if v := gotHeader.Get("Proxy-Authorization"); v != "" {
		t.Errorf("upstream received Proxy-Authorization %q; proxy credentials must not leave the proxy", v)
	}
	if v := gotHeader.Get("Proxy-Connection"); v != "" {
		t.Errorf("upstream received Proxy-Connection %q", v)
	}
}

func TestAuthenticateUnknownUserTakesAsLongAsWrongPassword(t *testing.T) {
	// If a request for an unknown username returns faster than a wrong
	// password for a real one, response timing tells an attacker which
	// usernames exist. Both paths should pay for a full bcrypt comparison.
	if testing.Short() {
		t.Skip("timing test skipped in -short mode")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hashing: %v", err)
	}
	a := NewAuthenticator(map[string]UserConfig{"alice": {PasswordHash: string(hash)}})

	// Take the fastest of a few attempts to filter out scheduling noise.
	fastest := func(user string) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			r.Header.Set("Proxy-Authorization", basicAuth(user, "wrong"))
			start := time.Now()
			if _, ok := a.Authenticate(r); ok {
				t.Fatalf("Authenticate(%q, wrong password) succeeded", user)
			}
			best = min(best, time.Since(start))
		}
		return best
	}

	known := fastest("alice")
	unknown := fastest("mallory")
	t.Logf("wrong password for known user: %v; unknown user: %v", known, unknown)

	// The two should be roughly equal. Allow a wide margin so the test is
	// not flaky on a busy machine; without the dummy comparison the gap is
	// several orders of magnitude.
	if unknown < known/4 {
		t.Errorf("unknown user rejected in %v, but a wrong password for a known user took %v: response time reveals which usernames exist", unknown, known)
	}
}

func TestDummyHashIsUsable(t *testing.T) {
	// A malformed dummy hash would make CompareHashAndPassword return early
	// and quietly bring back the timing difference.
	cost, err := bcrypt.Cost(dummyHash)
	if err != nil {
		t.Fatalf("dummyHash is not a valid bcrypt hash: %v", err)
	}
	if cost != bcrypt.DefaultCost {
		t.Errorf("dummyHash cost = %d, want bcrypt.DefaultCost (%d) to match hashes from 'prism hash-password'", cost, bcrypt.DefaultCost)
	}
}

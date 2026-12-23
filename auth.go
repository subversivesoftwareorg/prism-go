package main

import (
	"encoding/base64"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type Authenticator struct {
	users map[string]string // username -> password hash
}

// dummyHash is checked when the username is unknown, so that a failed login
// costs one bcrypt comparison whether or not the user exists. Without it,
// response time reveals which usernames are configured. It hashes a random,
// discarded value at bcrypt.DefaultCost, the cost "prism hash-password" uses.
var dummyHash = []byte("$2a$10$tK13GetRoboC2f00FHvCo.8AIs5L8Yf4ySM89jHG8W6V3z.Y8eynq")

func NewAuthenticator(users map[string]UserConfig) *Authenticator {
	userMap := make(map[string]string)
	for username, cfg := range users {
		userMap[username] = cfg.PasswordHash
	}
	return &Authenticator{users: userMap}
}

// Authenticate checks the Proxy-Authorization header and returns the username if valid.
// Returns empty string and false if authentication fails.
func (a *Authenticator) Authenticate(r *http.Request) (string, bool) {
	authHeader := r.Header.Get("Proxy-Authorization")
	if authHeader == "" {
		return "", false
	}

	// Parse "Basic <base64>"
	if !strings.HasPrefix(authHeader, "Basic ") {
		return "", false
	}

	decoded, err := base64.StdEncoding.DecodeString(authHeader[6:])
	if err != nil {
		return "", false
	}

	// Parse "username:password"
	creds := string(decoded)
	idx := strings.Index(creds, ":")
	if idx < 0 {
		return "", false
	}

	username := creds[:idx]
	password := creds[idx+1:]

	hash, ok := a.users[username]
	if !ok {
		// Spend the same time as a real check; see dummyHash.
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return "", false
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return "", false
	}

	return username, true
}

// RequireAuth sends 407 Proxy Authentication Required response
func RequireAuth(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="Prism"`)
	w.WriteHeader(http.StatusProxyAuthRequired)
	w.Write([]byte("Proxy authentication required"))
}

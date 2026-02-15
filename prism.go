package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

type ProxyHandler struct {
	auth   *Authenticator
	logger *UserLogger
	client *http.Client
}

func NewProxyHandler(auth *Authenticator, logger *UserLogger) *ProxyHandler {
	return &ProxyHandler{
		auth:   auth,
		logger: logger,
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse // Don't follow redirects
			},
		},
	}
}

func (p *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	username, ok := p.auth.Authenticate(r)
	if !ok {
		RequireAuth(w)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, username)
	} else {
		p.handleHTTP(w, r, username)
	}
}

func (p *ProxyHandler) handleHTTP(w http.ResponseWriter, r *http.Request, username string) {
	// Log the request
	entry := p.buildLogEntry(r)
	if err := p.logger.Log(username, entry); err != nil {
		log.Printf("Error logging request for %s: %v", username, err)
	}

	// Remove proxy-specific headers
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")

	// Create outgoing request
	outReq, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
	if err != nil {
		http.Error(w, "Error creating request", http.StatusInternalServerError)
		return
	}

	// Copy headers
	for key, values := range r.Header {
		for _, value := range values {
			outReq.Header.Add(key, value)
		}
	}

	// Forward the request
	resp, err := p.client.Do(outReq)
	if err != nil {
		http.Error(w, "Error forwarding request", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy response headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (p *ProxyHandler) handleConnect(w http.ResponseWriter, r *http.Request, username string) {
	// Log the CONNECT request (destination only, can't see encrypted content)
	entry := LogEntry{
		Method:    "CONNECT",
		Host:      r.Host,
		UserAgent: r.Header.Get("User-Agent"),
		Headers:   p.extractExtraHeaders(r),
	}
	if err := p.logger.Log(username, entry); err != nil {
		log.Printf("Error logging CONNECT for %s: %v", username, err)
	}

	// Connect to the destination
	destConn, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		http.Error(w, "Error connecting to destination", http.StatusBadGateway)
		return
	}

	// Hijack the client connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		destConn.Close()
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "Error hijacking connection", http.StatusInternalServerError)
		destConn.Close()
		return
	}

	// Send 200 Connection Established
	clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// Copy data bidirectionally
	go func() {
		io.Copy(destConn, clientConn)
		destConn.Close()
	}()
	go func() {
		io.Copy(clientConn, destConn)
		clientConn.Close()
	}()
}

func (p *ProxyHandler) buildLogEntry(r *http.Request) LogEntry {
	return LogEntry{
		Method:    r.Method,
		Host:      r.Host,
		Path:      r.URL.Path,
		UserAgent: r.Header.Get("User-Agent"),
		Headers:   p.extractExtraHeaders(r),
	}
}

func (p *ProxyHandler) extractExtraHeaders(r *http.Request) map[string]string {
	extra := make(map[string]string)
	for _, header := range p.logger.ExtraHeaders() {
		if value := r.Header.Get(header); value != "" {
			extra[header] = value
		}
	}
	if len(extra) == 0 {
		return nil
	}
	return extra
}

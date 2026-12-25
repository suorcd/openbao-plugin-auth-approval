// Command bao-approval-mcp is a standalone MCP proxy
// for the approval plugin (#71). MCP is the Model
// Context Protocol. Agents call tools over MCP. The
// proxy asks a human to approve one scoped token. The
// proxy spends the token itself. The agent never sees
// the enrollment token or the issued token.
//
// Run it on k3s on the Nebula mesh only. Never put it
// on the open web. See deploy/README.md.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// config is the proxy configuration file. It holds no
// secret value. It names secret files instead.
type config struct {
	Listen         string        `json:"listen"`
	BaoAddr        string        `json:"bao_addr"`
	Mount          string        `json:"mount"`
	CACertFile     string        `json:"ca_cert_file"`
	TLSCert        string        `json:"tls_cert_file"`
	TLSKey         string        `json:"tls_key_file"`
	ClientCA       string        `json:"client_ca_file"`
	AllowPlainHTTP bool          `json:"allow_plain_http"`
	Agents         []agentConfig `json:"agents"`
	Minions        minionConfig  `json:"minions"`
}

// agentConfig binds one MCP credential to one enrolled
// agent. The credential hash is hex SHA-256. A
// credential file is also allowed. The file holds the
// raw credential. The proxy hashes it at start.
type agentConfig struct {
	Name                string              `json:"name"`
	CredentialSHA256    string              `json:"credential_sha256"`
	CredentialFile      string              `json:"credential_file"`
	EnrollmentTokenFile string              `json:"enrollment_token_file"`
	AllowedScopes       []string            `json:"allowed_scopes"`
	AllowedPaths        map[string][]string `json:"allowed_paths"`
	MaxConcurrent       int                 `json:"max_concurrent"`
	RatePerMinute       int                 `json:"rate_per_minute"`
}

type agent struct {
	cfg      agentConfig
	credHash [32]byte
	mu       sync.Mutex
	pending  int
	window   time.Time
	count    int
}

// allow enforces the per-agent rate limit. It counts
// requests in one rolling minute window.
func (a *agent) allow(now time.Time) bool {
	limit := a.cfg.RatePerMinute
	if limit <= 0 {
		limit = 10
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.window) >= time.Minute {
		a.window = now
		a.count = 0
	}
	if a.count >= limit {
		return false
	}
	a.count++
	return true
}

func (a *agent) reserve() bool {
	max := a.cfg.MaxConcurrent
	if max <= 0 {
		max = 2
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending >= max {
		return false
	}
	a.pending++
	return true
}

func (a *agent) release() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending > 0 {
		a.pending--
	}
}

func (a *agent) scopeAllowed(scope string) bool {
	return scopeListed(a.cfg.AllowedScopes, scope)
}

func scopeListed(scopes []string, scope string) bool {
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// deniedPathRoots are path roots that read_secret
// never reads, even when the config names them.
var deniedPathRoots = []string{"auth", "sys", "identity", "cubbyhole"}

// pathUnderPrefix reports whether path equals prefix or
// is below it. The match stops at a "/" boundary.
func pathUnderPrefix(path, prefix string) bool {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" || path == "" {
		return false
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// pathDenied reports whether path is under a refused root.
func pathDenied(path string) bool {
	for _, root := range deniedPathRoots {
		if pathUnderPrefix(path, root) {
			return true
		}
	}
	return false
}

// validateAllowedReadPath checks one allowed path prefix.
func validateAllowedReadPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return fmt.Errorf("allowed path %q must be a plain prefix", p)
	}
	if !pathRe.MatchString(p) {
		return fmt.Errorf("allowed path %q must match the plain path pattern", p)
	}
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" || pathDenied(trimmed) {
		return fmt.Errorf("allowed path %q names a refused path root", p)
	}
	return nil
}

// pathAllowed reports whether read_secret may read path
// for the approved scope of this agent.
func (a *agent) pathAllowed(scope, path string) bool {
	if pathDenied(path) {
		return false
	}
	for _, prefix := range a.cfg.AllowedPaths[scope] {
		if pathUnderPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// handleEntry is one approval request in the proxy.
// The poll token and issued token stay in the proxy.
// The agent sees only the handle and the status.
type handleEntry struct {
	agent     string
	scope     string
	path      string
	requestID string
	pollToken string
	status    string
	token     string
	created   time.Time
	expiresAt time.Time
	polling   bool
	done      bool
}

// handleCollectGrace matches the plugin poll grace. A handle
// stays open for collection this long after the approval
// timeout, then the proxy closes it and frees its slot.
const handleCollectGrace = 5 * time.Minute

type server struct {
	cfg      *config
	agents   map[string]*agent
	http     *http.Client
	audit    io.Writer
	auditMu  sync.Mutex
	mu       sync.Mutex
	handles  map[string]*handleEntry
	now      func() time.Time
	executor executor
}

func newServer(cfg *config, audit io.Writer) (*server, error) {
	if err := checkListenerTLS(cfg); err != nil {
		return nil, err
	}
	if cfg.Mount == "" {
		cfg.Mount = "auth/approval"
	}
	u, err := url.Parse(cfg.BaoAddr)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bao_addr %q is not a valid URL", cfg.BaoAddr)
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("bao_addr must use https, or http on loopback only")
		}
	}
	if len(cfg.Agents) == 0 {
		return nil, errors.New("config needs at least one agent")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if cfg.CACertFile != "" {
		pemBytes, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("ca_cert_file holds no certificate")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	s := &server{
		cfg: cfg, agents: map[string]*agent{}, audit: audit,
		http: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			// A redirect can send X-Vault-Token to
			// another address. Refuse every redirect.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		handles: map[string]*handleEntry{}, now: time.Now,
	}
	s.executor = &inProcessExecutor{srv: s}
	seenCreds := map[[32]byte]string{}
	for _, ac := range cfg.Agents {
		if ac.Name == "" || ac.EnrollmentTokenFile == "" {
			return nil, errors.New("each agent needs name and enrollment_token_file")
		}
		for scope, paths := range ac.AllowedPaths {
			if !scopeRe.MatchString(scope) || !scopeListed(ac.AllowedScopes, scope) {
				return nil, fmt.Errorf(
					"agent %q allowed_paths names scope %q that is not in allowed_scopes",
					ac.Name, scope)
			}
			for _, p := range paths {
				if err := validateAllowedReadPath(p); err != nil {
					return nil, fmt.Errorf("agent %q allowed_paths: %w", ac.Name, err)
				}
			}
		}
		if _, dup := s.agents[ac.Name]; dup {
			return nil, fmt.Errorf("duplicate agent %q", ac.Name)
		}
		a := &agent{cfg: ac}
		switch {
		case ac.CredentialSHA256 != "":
			raw, err := hex.DecodeString(ac.CredentialSHA256)
			if err != nil || len(raw) != 32 {
				return nil, fmt.Errorf("agent %q credential_sha256 is not hex SHA-256", ac.Name)
			}
			copy(a.credHash[:], raw)
		case ac.CredentialFile != "":
			raw, err := os.ReadFile(ac.CredentialFile)
			if err != nil {
				return nil, fmt.Errorf("read credential file: %w", err)
			}
			a.credHash = sha256.Sum256([]byte(strings.TrimSpace(string(raw))))
		default:
			return nil, fmt.Errorf("agent %q needs credential_sha256 or credential_file", ac.Name)
		}
		if other, dup := seenCreds[a.credHash]; dup {
			return nil, fmt.Errorf(
				"agents %q and %q share one credential", other, ac.Name)
		}
		seenCreds[a.credHash] = ac.Name
		s.agents[ac.Name] = a
	}
	return s, nil
}

// checkListenerTLS refuses a partial TLS config and plain
// HTTP on a non-loopback address without an explicit flag.
func checkListenerTLS(cfg *config) error {
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return errors.New("tls_cert_file and tls_key_file must be set together")
	}
	if cfg.ClientCA != "" && cfg.TLSCert == "" {
		return errors.New("client_ca_file needs tls_cert_file and tls_key_file")
	}
	if cfg.TLSCert != "" || cfg.AllowPlainHTTP {
		return nil
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:8471"
	}
	host := listen
	if h, _, err := net.SplitHostPort(listen); err == nil {
		host = h
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("plain HTTP on a non-loopback listener needs allow_plain_http true")
}

// authenticate maps a bearer credential to one agent.
// It compares hashes in constant time. Identity comes
// from the credential. It never comes from arguments.
func (s *server) authenticate(cred string) *agent {
	if cred == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(cred))
	var found *agent
	for _, a := range s.agents {
		if subtle.ConstantTimeCompare(sum[:], a.credHash[:]) == 1 {
			found = a
		}
	}
	return found
}

// auditLog writes one structured audit line. It never
// writes a token, a credential, a reason, or a claim
// value. Claim keys only.
func (s *server) auditLog(event string, a *agent, scope, handle, status string) {
	if s.audit == nil {
		return
	}
	name := ""
	if a != nil {
		name = a.cfg.Name
	}
	line, _ := json.Marshal(map[string]interface{}{
		"time": s.now().UTC().Format(time.RFC3339), "event": event,
		"agent": name, "scope": scope, "handle": handle, "status": status,
	})
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_, _ = s.audit.Write(append(line, '\n'))
}

// baoDo sends one OpenBao API request.
func (s *server) baoDo(method, path, token string, body interface{}) (map[string]interface{}, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method,
		strings.TrimRight(s.cfg.BaoAddr, "/")+"/v1/"+path, reader)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("openbao %s %s: status %d", method, path, resp.StatusCode)
	}
	out := map[string]interface{}{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("parse openbao reply: %w", err)
		}
	}
	return out, nil
}

var (
	scopeRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	pathRe  = regexp.MustCompile(`^[a-zA-Z0-9._/-]{1,256}$`)
)

func randomHandle() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// expireHandles closes handles past their deadline.
// It clears stored tokens and poll tokens, keeps terminal
// handles closed, and releases the slot once for a pending
// handle. It returns the count of newly expired handles.
func (s *server) expireHandles(now time.Time) int {
	s.mu.Lock()
	var expired []*handleEntry
	for _, e := range s.handles {
		if e.expiresAt.IsZero() || !now.After(e.expiresAt) {
			continue
		}
		wasDone := e.done
		e.status = "expired"
		e.done = true
		e.token = ""
		e.pollToken = ""
		if !wasDone {
			expired = append(expired, e)
		}
	}
	s.mu.Unlock()
	for _, e := range expired {
		if ag := s.agents[e.agent]; ag != nil {
			ag.release()
		}
	}
	return len(expired)
}

// toolRequestApproval starts one async approval login.
func (s *server) toolRequestApproval(a *agent, args map[string]interface{}) (map[string]interface{}, error) {
	s.expireHandles(s.now())
	scope, _ := args["scope"].(string)
	reason, _ := args["reason"].(string)
	if !scopeRe.MatchString(scope) {
		return nil, errors.New("scope is required and must be a plain name")
	}
	if !a.scopeAllowed(scope) {
		s.auditLog("request_refused", a, scope, "", "scope_not_allowed")
		return nil, errors.New("scope is not allowed for this agent")
	}
	path, _ := args["path"].(string)
	if !pathRe.MatchString(path) || strings.Contains(path, "..") ||
		strings.HasPrefix(path, "/") {
		return nil, errors.New("path is required and must be a plain secret path")
	}
	if !a.pathAllowed(scope, path) {
		s.auditLog("request_refused", a, scope, "", "path_not_allowed")
		return nil, errors.New("path is not allowed for this agent")
	}
	if len(reason) > 256 {
		return nil, errors.New("reason is too long")
	}
	claims := map[string]string{}
	if raw, ok := args["claims"].(map[string]interface{}); ok {
		if len(raw) > 8 {
			return nil, errors.New("too many claims")
		}
		for k, v := range raw {
			if k == "path" {
				continue
			}
			sv, ok := v.(string)
			if !ok || len(sv) > 512 {
				return nil, errors.New("claims must be short strings")
			}
			claims[k] = sv
		}
	}
	if len(claims) >= 8 {
		return nil, errors.New("too many claims")
	}
	claims["path"] = path
	if !a.allow(s.now()) {
		s.auditLog("request_refused", a, scope, "", "rate_limited")
		return nil, errors.New("rate limit: try again later")
	}
	if !a.reserve() {
		s.auditLog("request_refused", a, scope, "", "concurrency_limit")
		return nil, errors.New("too many pending requests for this agent")
	}
	tokenRaw, err := os.ReadFile(a.cfg.EnrollmentTokenFile)
	if err != nil {
		a.release()
		return nil, errors.New("read enrollment token file failed")
	}
	body := map[string]interface{}{
		"agent_id":    a.cfg.Name,
		"agent_token": strings.TrimSpace(string(tokenRaw)),
		"reason":      reason, "scope": scope, "async": true,
		"claims": claims,
	}
	if ttl, ok := args["requested_ttl_seconds"].(float64); ok && ttl > 0 {
		body["requested_ttl"] = int(ttl)
	}
	mount := strings.Trim(s.cfg.Mount, "/")
	resp, err := s.baoDo(http.MethodPost, mount+"/login", "", body)
	if err != nil {
		a.release()
		s.auditLog("request_failed", a, scope, "", "login_error")
		return nil, errors.New("approval login failed")
	}
	data, _ := resp["data"].(map[string]interface{})
	requestID, _ := data["request_id"].(string)
	pollToken, _ := data["poll_token"].(string)
	if requestID == "" || pollToken == "" {
		a.release()
		return nil, errors.New("approval login returned no request")
	}
	// The plugin reports the remaining approval timeout.
	// Add the collection grace. After that the handle is dead.
	exp, _ := data["expires_in_seconds"].(float64)
	if exp <= 0 {
		exp = 3600
	}
	expiresAt := s.now().Add(time.Duration(exp)*time.Second + handleCollectGrace)
	handle, err := randomHandle()
	if err != nil {
		a.release()
		return nil, err
	}
	s.mu.Lock()
	// Bound stored handles. Drop terminal entries first.
	if len(s.handles) >= 1024 {
		for k, e := range s.handles {
			if e.done {
				delete(s.handles, k)
			}
		}
	}
	if len(s.handles) >= 1024 {
		s.mu.Unlock()
		a.release()
		return nil, errors.New("proxy handle store is full")
	}
	s.handles[handle] = &handleEntry{
		agent: a.cfg.Name, scope: scope, path: path,
		requestID: requestID, pollToken: pollToken,
		status: "pending", created: s.now(), expiresAt: expiresAt,
	}
	s.mu.Unlock()
	s.auditLog("request", a, scope, handle, "pending")
	return map[string]interface{}{"handle": handle, "status": "pending"}, nil
}

// lookupHandle returns one handle for its owner only.
// Another agent sees the same error as a missing one.
func (s *server) lookupHandle(a *agent, handle string) (*handleEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.handles[handle]
	if !ok || e.agent != a.cfg.Name {
		return nil, errors.New("handle not found")
	}
	return e, nil
}

// toolPollApproval polls one handle. On approval the
// issued token stays in the proxy entry. One poll may
// be in flight for each handle.
func (s *server) toolPollApproval(a *agent, args map[string]interface{}) (map[string]interface{}, error) {
	s.expireHandles(s.now())
	handle, _ := args["handle"].(string)
	e, err := s.lookupHandle(a, handle)
	if err != nil {
		return nil, err
	}
	if !a.allow(s.now()) {
		s.auditLog("poll_refused", a, e.scope, handle, "rate_limited")
		return nil, errors.New("rate limit: try again later")
	}
	s.mu.Lock()
	if e.done {
		status := e.status
		s.mu.Unlock()
		return map[string]interface{}{"handle": handle, "status": status}, nil
	}
	if e.polling {
		s.mu.Unlock()
		return nil, errors.New("poll already in progress")
	}
	e.polling = true
	requestID, pollToken, scope := e.requestID, e.pollToken, e.scope
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		e.polling = false
		s.mu.Unlock()
	}()
	mount := strings.Trim(s.cfg.Mount, "/")
	resp, err := s.baoDo(http.MethodPost, mount+"/poll", "", map[string]interface{}{
		"request_id": requestID, "poll_token": pollToken,
	})
	if err != nil {
		return nil, errors.New("approval poll failed")
	}
	data, _ := resp["data"].(map[string]interface{})
	newStatus, _ := data["status"].(string)
	if newStatus == "" {
		newStatus = "pending"
	}
	s.mu.Lock()
	if e.done {
		status := e.status
		s.mu.Unlock()
		return map[string]interface{}{"handle": handle, "status": status}, nil
	}
	e.status = newStatus
	if newStatus != "pending" {
		e.done = true
		e.pollToken = ""
		if auth, ok := resp["auth"].(map[string]interface{}); ok {
			e.token, _ = auth["client_token"].(string)
		}
	}
	s.mu.Unlock()
	if newStatus != "pending" {
		a.release()
	}
	s.auditLog("poll", a, scope, handle, newStatus)
	return map[string]interface{}{"handle": handle, "status": newStatus}, nil
}

// toolReadSecret spends the approved token inside the
// proxy. It returns secret data only, never the token.
// The path must match the approved path and be under an
// allowed prefix of the approved scope.
func (s *server) toolReadSecret(a *agent, args map[string]interface{}) (map[string]interface{}, error) {
	s.expireHandles(s.now())
	handle, _ := args["handle"].(string)
	path, _ := args["path"].(string)
	if !pathRe.MatchString(path) || strings.Contains(path, "..") ||
		strings.HasPrefix(path, "/") {
		return nil, errors.New("path must be a plain secret path")
	}
	e, err := s.lookupHandle(a, handle)
	if err != nil {
		return nil, err
	}
	if !a.allow(s.now()) {
		s.auditLog("read_secret_refused", a, e.scope, handle, "rate_limited")
		return nil, errors.New("rate limit: try again later")
	}
	if path != e.path {
		s.auditLog("read_secret_refused", a, e.scope, handle, "path_not_approved")
		return nil, errors.New("path does not match the approved request")
	}
	if !a.pathAllowed(e.scope, path) {
		s.auditLog("read_secret_refused", a, e.scope, handle, "path_not_allowed")
		return nil, errors.New("path is not allowed for this agent")
	}
	s.mu.Lock()
	token, status := e.token, e.status
	s.mu.Unlock()
	if status != "approved" || token == "" {
		return nil, errors.New("handle is not approved")
	}
	data, err := s.executor.ReadSecret(token, path)
	if err != nil {
		s.auditLog("read_secret", a, e.scope, handle, "error")
		return nil, errors.New("read secret failed")
	}
	s.auditLog("read_secret", a, e.scope, handle, "ok")
	return map[string]interface{}{"data": data}, nil
}

func toolDefs() []map[string]interface{} {
	str := map[string]interface{}{"type": "string"}
	return []map[string]interface{}{
		{
			"name":        "request_approval",
			"description": "Request human approval for one scope and one secret path. Returns a handle. Poll the handle for the decision.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"scope":                 str,
					"path":                  str,
					"reason":                str,
					"claims":                map[string]interface{}{"type": "object"},
					"requested_ttl_seconds": map[string]interface{}{"type": "number"},
				},
				"required": []string{"scope", "path", "reason"},
			},
		},
		{
			"name":        "poll_approval",
			"description": "Poll one approval handle. Status is pending, approved, denied, or expired.",
			"inputSchema": map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"handle": str},
				"required":   []string{"handle"},
			},
		},
		{
			"name":        "read_secret",
			"description": "Read the one approved secret path for the handle. The token stays in the proxy.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"handle": str, "path": str,
				},
				"required": []string{"handle", "path"},
			},
		},
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// handleRPC serves one MCP JSON-RPC message for one
// authenticated agent. It returns nil for notifications.
func (s *server) handleRPC(a *agent, raw []byte) []byte {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcError(nil, -32700, "parse error")
	}
	if len(req.ID) == 0 {
		return nil // notification, for example initialized
	}
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		version := params.ProtocolVersion
		if version != "2024-11-05" && version != "2025-03-26" &&
			version != "2025-06-18" {
			version = "2025-03-26"
		}
		return rpcResult(req.ID, map[string]interface{}{
			"protocolVersion": version,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"serverInfo": map[string]interface{}{
				"name": "bao-approval-mcp", "version": "0.0.1-alpha.0",
			},
		})
	case "ping":
		return rpcResult(req.ID, map[string]interface{}{})
	case "tools/list":
		return rpcResult(req.ID, map[string]interface{}{"tools": toolDefs()})
	case "tools/call":
		var params struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcError(req.ID, -32602, "invalid params")
		}
		var out map[string]interface{}
		var err error
		switch params.Name {
		case "request_approval":
			out, err = s.toolRequestApproval(a, params.Arguments)
		case "poll_approval":
			out, err = s.toolPollApproval(a, params.Arguments)
		case "read_secret":
			out, err = s.toolReadSecret(a, params.Arguments)
		default:
			return rpcError(req.ID, -32602, "unknown tool")
		}
		if err != nil {
			return rpcResult(req.ID, map[string]interface{}{
				"isError": true,
				"content": []map[string]interface{}{
					{"type": "text", "text": err.Error()},
				},
			})
		}
		text, _ := json.Marshal(out)
		return rpcResult(req.ID, map[string]interface{}{
			"isError":           false,
			"structuredContent": out,
			"content": []map[string]interface{}{
				{"type": "text", "text": string(text)},
			},
		})
	default:
		return rpcError(req.ID, -32601, "method not found")
	}
}

func rpcResult(id json.RawMessage, result interface{}) []byte {
	raw, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": id, "result": result,
	})
	return raw
}

func rpcError(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	raw, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]interface{}{"code": code, "message": msg},
	})
	return raw
}

// httpHandler serves streamable HTTP MCP at /mcp. Each
// request needs a bearer credential. GET is refused.
// This proxy sends no server-initiated messages.
func (s *server) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		cred := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		a := s.authenticate(cred)
		if a == nil {
			s.auditLog("auth_refused", nil, "", "", "unauthorized")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := s.handleRPC(a, raw)
		if resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	})
	return mux
}

// serveStdio serves MCP over stdin and stdout for one
// named local agent. Local process access is the gate.
func (s *server) serveStdio(a *agent, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64<<10), 64<<10)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if resp := s.handleRPC(a, line); resp != nil {
			if _, err := out.Write(append(resp, '\n')); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// checkRootOwned refuses group or world writable files
// and files not owned by root. Root runs it at start.
func checkRootOwned(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group or world writable", path)
	}
	return nil
}

// checkSecretFile refuses a secret file that another user can
// read. The owner must be root or this user. Group access is
// allowed only for this process group.
func checkSecretFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s has no stat data", path)
	}
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by another user", path)
	}
	perm := info.Mode().Perm()
	if perm&0o007 != 0 {
		return fmt.Errorf("%s is world accessible", path)
	}
	if perm&0o070 != 0 && int(stat.Gid) != os.Getegid() {
		return fmt.Errorf("%s is accessible to another group", path)
	}
	return nil
}

// checkTrustedFile refuses a file that another user can change.
// The owner must be root or this user.
func checkTrustedFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s has no stat data", path)
	}
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by another user", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group or world writable", path)
	}
	return nil
}

// checkTrustedDir refuses a directory that another user can change.
// The owner must be root or this user.
func checkTrustedDir(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s has no stat data", path)
	}
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by another user", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group or world writable", path)
	}
	return nil
}

func loadConfig(path string) (*config, error) {
	if err := checkTrustedFile(path); err != nil {
		return nil, err
	}
	if err := checkTrustedDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &config{}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	for _, a := range cfg.Agents {
		for _, p := range []string{a.EnrollmentTokenFile, a.CredentialFile} {
			if p != "" {
				if err := checkSecretFile(p); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, p := range []string{cfg.CACertFile, cfg.TLSCert, cfg.ClientCA} {
		if p != "" {
			if err := checkTrustedFile(p); err != nil {
				return nil, err
			}
		}
	}
	if cfg.TLSKey != "" {
		if err := checkSecretFile(cfg.TLSKey); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// newHTTPServer builds the proxy HTTP server with bounded
// timeouts for slow clients and idle connections.
func newHTTPServer(cfg *config, handler http.Handler) *http.Server {
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:8471"
	}
	return &http.Server{
		Addr:              listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

func main() {
	configPath := flag.String("config", "/etc/bao-approval-mcp/config.json", "config file path")
	stdioAgent := flag.String("stdio-agent", "", "serve stdio MCP as this agent")
	flag.Parse()
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv, err := newServer(cfg, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *stdioAgent != "" {
		a := srv.agents[*stdioAgent]
		if a == nil {
			fmt.Fprintln(os.Stderr, "unknown stdio agent")
			os.Exit(1)
		}
		if err := srv.serveStdio(a, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	httpSrv := newHTTPServer(cfg, srv.httpHandler())
	if cfg.ClientCA != "" {
		pemBytes, err := os.ReadFile(cfg.ClientCA)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			fmt.Fprintln(os.Stderr, "client_ca_file holds no certificate")
			os.Exit(1)
		}
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  pool,
		}
	}
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		err = httpSrv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		// Plain HTTP is for a Nebula-only listener or a
		// local test. Docs state the limit plainly.
		err = httpSrv.ListenAndServe()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

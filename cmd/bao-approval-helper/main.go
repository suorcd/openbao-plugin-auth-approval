// Command bao-approval-helper is the client helper set
// for the approval plugin (#22). It holds no ambient
// credential. Each run asks a human to approve one
// scoped token, spends it, and exits.
//
// Subcommands: kubectl, priv, ssh. See nix/README.md.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// config is the root-owned helper configuration.
// The enrollment token lives in its own file.
// The config names that file. It holds no secret.
type config struct {
	BaoAddr        string   `json:"bao_addr"`
	Mount          string   `json:"mount"`
	AgentID        string   `json:"agent_id"`
	AgentTokenFile string   `json:"agent_token_file"`
	CACertFile     string   `json:"ca_cert_file"`
	AllowedUsers   []string `json:"allowed_users"`
	PrivScope      string   `json:"priv_scope"`
	KubectlScope   string   `json:"kubectl_scope"`
	KubernetesRole string   `json:"kubernetes_role"`
	// KubernetesNamespace names the namespace for the
	// kubernetes creds request. Some roles need it.
	KubernetesNamespace string `json:"kubernetes_namespace"`
	SSHScope            string `json:"ssh_scope"`
	SSHRole             string `json:"ssh_role"`
}

// userAllowed checks the invoking user allowlist.
// An empty list allows nobody. The check runs before
// any approval prompt, so local processes cannot spam
// the approver through the privilege helper.
func (c *config) userAllowed(user string) bool {
	for _, allowed := range c.AllowedUsers {
		if user != "" && user == allowed {
			return true
		}
	}
	return false
}

// Fixed config paths. The priv identity and the agent
// identity are separate enrollments. The priv config and
// token are root-only. The agent config and token are
// readable by the agent user for kubectl and ssh. The
// agent token must carry only those scopes. Server-side
// roles enforce the rest. See nix/README.md.
const (
	privConfigPath  = "/etc/bao-approval-helper/config.json"
	agentConfigPath = "/etc/bao-approval-helper/agent.json"
)

// resolveConfigPath picks the config file. Root and priv
// read the fixed priv path only. A -config flag or the
// BAO_APPROVAL_CONFIG value is a refusal, never a choice.
// That refusal closes the mock-server bypass. An agent
// user may point kubectl or ssh at another config file.
func resolveConfigPath(sub, flagPath, envPath string, euid int) (string, error) {
	if euid == 0 || sub == "priv" {
		if flagPath != "" || envPath != "" {
			return "", errors.New(
				"priv config path is fixed: -config and BAO_APPROVAL_CONFIG are refused as root")
		}
		return privConfigPath, nil
	}
	if flagPath != "" {
		return flagPath, nil
	}
	if envPath != "" {
		return envPath, nil
	}
	return agentConfigPath, nil
}

// checkRootOwned requires root ownership. It also refuses
// group or world write access. Root checks the config
// file, its parent directory, the token file, the CA
// file, and the command before it trusts any of them.
func checkRootOwned(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkRootOwnedInfo(info, path)
}

// checkRootOwnedInfo is checkRootOwned on stat data
// the caller already holds, for example fstat data
// from an open descriptor. No path lookup repeats.
// Linux reports mode 0777 for a symlink. A symlink
// gets the owner check only. The caller checks its
// parent directory separately.
func checkRootOwnedInfo(info os.FileInfo, path string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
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

func loadConfig(path string) (*config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := &config{}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Mount == "" {
		cfg.Mount = "auth/approval"
	}
	return cfg, nil
}

// client talks to OpenBao over the direct HTTP API.
// It never shells out to the bao CLI. A hidden CLI
// lookup could burn a token use (#23).
type client struct {
	cfg  *config
	http *http.Client
}

func newClient(cfg *config) (*client, error) {
	u, err := url.Parse(cfg.BaoAddr)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bao_addr %q is not a valid URL", cfg.BaoAddr)
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("bao_addr must use https, or http on loopback only")
		}
	}
	if cfg.AgentID == "" || cfg.AgentTokenFile == "" {
		return nil, errors.New("agent_id and agent_token_file are required")
	}
	if err := checkSecretFile(cfg.AgentTokenFile); err != nil {
		return nil, err
	}
	if cfg.CACertFile != "" {
		if err := checkTrustedFile(cfg.CACertFile); err != nil {
			return nil, err
		}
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
	// The login call waits for a human. The timeout
	// must exceed the mount approval timeout.
	// A redirect can send the token and the login body
	// to another address. Refuse every redirect.
	return &client{cfg: cfg, http: &http.Client{
		Transport: transport, Timeout: 180 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

// do sends one API request. It returns the parsed body.
// A non-2xx status is an error. Denial fails closed.
func (c *client) do(method, path, token string, body interface{}) (map[string]interface{}, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method,
		strings.TrimRight(c.cfg.BaoAddr, "/")+"/v1/"+path, reader)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := c.http.Do(req)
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

// login requests approval for one scope. It returns the
// approved token. Denial and timeout are errors.
func (c *client) login(scope string, claims map[string]string, reason string) (string, error) {
	tokenRaw, err := os.ReadFile(c.cfg.AgentTokenFile)
	if err != nil {
		return "", fmt.Errorf("read agent token file: %w", err)
	}
	body := map[string]interface{}{
		"agent_id":    c.cfg.AgentID,
		"agent_token": strings.TrimSpace(string(tokenRaw)),
		"reason":      reason,
	}
	if scope != "" {
		body["scope"] = scope
	}
	if len(claims) > 0 {
		body["claims"] = claims
	}
	mount := strings.Trim(c.cfg.Mount, "/")
	resp, err := c.do(http.MethodPost, mount+"/login", "", body)
	if err != nil {
		return "", fmt.Errorf("approval login: %w", err)
	}
	auth, _ := resp["auth"].(map[string]interface{})
	token, _ := auth["client_token"].(string)
	if token == "" {
		return "", errors.New("approval login returned no token")
	}
	return token, nil
}

// lookupMeta burns one token use on purpose. The
// privilege helper verifies approved claims with it.
// Budget the scope token_num_uses for this call.
func (c *client) lookupMeta(token string) (map[string]string, error) {
	resp, err := c.do(http.MethodGet, "auth/token/lookup-self", token, nil)
	if err != nil {
		return nil, err
	}
	data, _ := resp["data"].(map[string]interface{})
	rawMeta, _ := data["meta"].(map[string]interface{})
	meta := map[string]string{}
	for k, v := range rawMeta {
		if s, ok := v.(string); ok {
			meta[k] = s
		}
	}
	return meta, nil
}

var (
	kubeRolePattern      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	kubeNamespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// validateKubeRole checks the role claim and URL path segment.
func validateKubeRole(role string) error {
	if !kubeRolePattern.MatchString(role) || strings.Contains(role, "..") {
		return fmt.Errorf("kubernetes role %q is not valid", role)
	}
	return nil
}

// validateKubeNamespace checks the namespace claim value.
func validateKubeNamespace(namespace string) error {
	if !kubeNamespacePattern.MatchString(namespace) {
		return fmt.Errorf("kubernetes namespace %q is not valid", namespace)
	}
	return nil
}

// kubectlCredential approves, spends the token at the
// kubernetes secrets engine, and renders ExecCredential
// JSON. Denial returns no JSON and an error.
func (c *client) kubectlCredential(scope, role, namespace string) ([]byte, error) {
	if err := validateKubeRole(role); err != nil {
		return nil, err
	}
	if namespace != "" {
		if err := validateKubeNamespace(namespace); err != nil {
			return nil, err
		}
	}
	// Role and namespace are claims. The approver sees
	// verified values, not only reason text.
	claims := map[string]string{"role": role}
	if namespace != "" {
		claims["k8s_namespace"] = namespace
	}
	token, err := c.login(scope, claims, "kubectl credential for role "+role)
	if err != nil {
		return nil, err
	}
	// The kubernetes creds path takes POST only.
	// A GET fails and burns the approved token use.
	body := map[string]interface{}{}
	if namespace != "" {
		body["kubernetes_namespace"] = namespace
	}
	resp, err := c.do(http.MethodPost, "kubernetes/creds/"+role, token, body)
	if err != nil {
		return nil, err
	}
	data, _ := resp["data"].(map[string]interface{})
	k8sToken, _ := data["service_account_token"].(string)
	if k8sToken == "" {
		return nil, errors.New("kubernetes creds returned no token")
	}
	lease, _ := resp["lease_duration"].(float64)
	expires := time.Now().Add(time.Duration(lease) * time.Second)
	return json.Marshal(map[string]interface{}{
		"apiVersion": "client.authentication.k8s.io/v1",
		"kind":       "ExecCredential",
		"status": map[string]interface{}{
			"token":               k8sToken,
			"expirationTimestamp": expires.UTC().Format(time.RFC3339),
		},
	})
}

// commandDigest binds the resolved executable path,
// the applet name, argv, invoking user, host, and
// working directory. A bare command name never enters
// the digest as the executable path.
func commandDigest(exe, applet string, argv []string, user, host, cwd string) string {
	canonical, _ := json.Marshal(map[string]interface{}{
		"exe": exe, "applet": applet, "argv": argv,
		"user": user, "host": host, "cwd": cwd,
	})
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// verifyClaims checks approved token metadata against
// the command about to run. Any mismatch refuses.
func verifyClaims(meta map[string]string, digest, target string) error {
	if meta["claim_command_sha256"] == "" {
		return errors.New("approved token carries no command claim")
	}
	if meta["claim_command_sha256"] != digest {
		return errors.New("command digest does not match approved claim: refusing")
	}
	if meta["claim_target"] != target {
		return errors.New("target does not match approved claim: refusing")
	}
	return nil
}

// verifyPrivClaims also checks the readable command and
// the working directory. The approver sees both values
// as verified claims, not as unverified reason text.
func verifyPrivClaims(meta map[string]string, digest, target, command, cwd string) error {
	if err := verifyClaims(meta, digest, target); err != nil {
		return err
	}
	if meta["claim_command"] != command {
		return errors.New("command does not match approved claim: refusing")
	}
	if meta["claim_cwd"] != cwd {
		return errors.New("cwd does not match approved claim: refusing")
	}
	return nil
}

var appletPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// privCommandClaim builds the readable command claim.
// It names the resolved executable path first. A
// multicall symlink also names its applet, the base
// name of argv[0]. Execution keeps that applet name
// as argv[0], so busybox style tools still work.
// The approver sees both names in one claim.
func privCommandClaim(exe string, argv []string) (string, string, error) {
	if len(argv) == 0 {
		return "", "", errors.New("priv needs a command after --")
	}
	applet := filepath.Base(argv[0])
	if !appletPattern.MatchString(applet) ||
		strings.HasPrefix(applet, "-") {
		return "", "", fmt.Errorf("command name %q is not valid", argv[0])
	}
	command := exe
	if applet != filepath.Base(exe) {
		command += " as " + applet
	}
	if len(argv) > 1 {
		// Quote args with whitespace, quotes, or
		// non-ASCII bytes. The approver must see exact
		// argument boundaries. Hidden Unicode must not
		// change the command text.
		quoted := make([]string, len(argv)-1)
		for i, arg := range argv[1:] {
			if arg == "" || !isPlainASCII(arg) ||
				strings.ContainsAny(arg, " 	\"'$\\") {
				quoted[i] = strconv.QuoteToASCII(arg)
			} else {
				quoted[i] = arg
			}
		}
		command += " " + strings.Join(quoted, " ")
	}
	return command, applet, nil
}

// isPlainASCII reports whether s is only printable ASCII.
func isPlainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// splitSubcommand finds the subcommand name in args.
// Flags before it may take a value. A value may equal
// a subcommand name, for example -scope ssh. The scan
// skips each known flag value. It returns the flag
// part and the part from the subcommand name on.
func splitSubcommand(args []string) ([]string, []string) {
	valueFlags := map[string]bool{
		"-config": true, "--config": true,
		"-scope": true, "--scope": true,
		"-role": true, "--role": true,
		"-principal": true, "--principal": true,
		"-namespace": true, "--namespace": true,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "kubectl" || arg == "priv" || arg == "ssh" {
			if i == 0 {
				return nil, args
			}
			return args[:i], args[i:]
		}
		if valueFlags[arg] {
			i++ // skip the flag value
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			break
		}
	}
	return args, nil
}

// checkArgv0Ownership guards multicall applet choice.
// A path with a slash names the applet through its base
// name. That path and its parent must be root-owned and
// not group or world writable. A user symlink in /tmp
// must not pick an applet name for a root binary. A
// bare name has no path to check. Resolution and the
// root checks on the target still apply.
func checkArgv0Ownership(argv0 string) error {
	if !strings.Contains(argv0, "/") {
		return nil
	}
	info, err := os.Lstat(argv0)
	if err != nil {
		return err
	}
	if err := checkRootOwnedInfo(info, argv0); err != nil {
		return err
	}
	return checkRootOwned(filepath.Dir(argv0))
}

// watchSignals runs cleanup on SIGINT or SIGTERM, then
// exits nonzero. Deferred cleanup alone does not run
// on a signal. SSH key material must not survive one.
func watchSignals(sigs chan os.Signal, cleanup func(), exit func(int)) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-sigs:
			cleanup()
			exit(130)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(sigs)
		close(done)
	}
}

// resolveExe returns the canonical absolute path of a
// command. Symlinks resolve before the digest.
func resolveExe(name string) (string, error) {
	path := name
	if !strings.Contains(name, "/") {
		found, err := exec.LookPath(name)
		if err != nil {
			return "", err
		}
		path = found
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

var (
	sshPrincipalPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	sshTargetPattern    = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	sshRolePattern      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
)

// validateSSHRole checks the role claim and URL path segment.
func validateSSHRole(role string) error {
	if !sshRolePattern.MatchString(role) || strings.Contains(role, "..") {
		return fmt.Errorf("ssh role %q is not valid", role)
	}
	return nil
}

// validateSSHPrincipal refuses flag injection. A leading
// hyphen could turn the destination into an ssh option.
func validateSSHPrincipal(principal string) error {
	if !sshPrincipalPattern.MatchString(principal) ||
		strings.HasPrefix(principal, "-") {
		return fmt.Errorf("ssh principal %q is not valid", principal)
	}
	return nil
}

// validateSSHTarget accepts a host name or an IP literal
// in text form. It refuses options and whitespace.
func validateSSHTarget(target string) error {
	if net.ParseIP(target) != nil {
		return nil
	}
	if !sshTargetPattern.MatchString(target) ||
		strings.HasPrefix(target, "-") {
		return fmt.Errorf("ssh target %q is not valid", target)
	}
	return nil
}

// sshArgs builds the ssh argument list. The bare -- ends
// option parsing before the destination.
func sshArgs(keyPath, certPath, principal, target string, rest []string) []string {
	args := []string{
		"-i", keyPath,
		"-o", "CertificateFile=" + certPath,
		"-o", "IdentitiesOnly=yes",
		"--",
		principal + "@" + target,
	}
	return append(args, rest...)
}

// makeSSHKeypair creates one ed25519 keypair in tmpfs
// when available. Cleanup removes all key material.
func makeSSHKeypair() (dir, keyPath, publicKey string, cleanup func(), err error) {
	parent := ""
	if info, statErr := os.Stat("/dev/shm"); statErr == nil && info.IsDir() {
		parent = "/dev/shm"
	}
	dir, err = os.MkdirTemp(parent, "bao-ssh-*")
	if err != nil {
		return "", "", "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		cleanup()
		return "", "", "", nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "bao-approval-helper")
	if err != nil {
		cleanup()
		return "", "", "", nil, err
	}
	keyPath = filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		cleanup()
		return "", "", "", nil, err
	}
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		cleanup()
		return "", "", "", nil, err
	}
	publicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return dir, keyPath, publicKey, cleanup, nil
}

// sshCommandClaim turns the ssh arguments into one claim value.
// An empty argument list names an interactive session.
func sshCommandClaim(rest []string) (string, error) {
	if len(rest) == 0 {
		return "interactive shell", nil
	}
	command := strings.Join(rest, " ")
	if strings.TrimSpace(command) == "" {
		return "", errors.New("ssh remote command must not be empty")
	}
	if len(command) > 512 {
		return "", errors.New("ssh remote command is too long for a claim")
	}
	if !isPlainASCII(command) {
		return "", errors.New("ssh remote command may contain only printable ASCII")
	}
	return command, nil
}

// runSSH signs one ephemeral key after approval, runs
// ssh as a child, then wipes the key material. The
// helper signs, so command binding holds here. A token
// holder signing alone could change force-command.
func runSSH(cfg *config, c *client, principal, target string, rest []string) error {
	if err := validateSSHPrincipal(principal); err != nil {
		return err
	}
	if err := validateSSHTarget(target); err != nil {
		return err
	}
	command, err := sshCommandClaim(rest)
	if err != nil {
		return err
	}
	scope := cfg.SSHScope
	if scope == "" {
		scope = "ssh"
	}
	role := cfg.SSHRole
	if role == "" {
		role = "agent"
	}
	if err := validateSSHRole(role); err != nil {
		return err
	}
	_, keyPath, publicKey, cleanup, err := makeSSHKeypair()
	if err != nil {
		return err
	}
	defer cleanup()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer watchSignals(sigs, cleanup, os.Exit)()
	token, err := c.login(scope, map[string]string{
		"target":          target,
		"principal":       principal,
		"command":         command,
		"target_enforced": "false",
		"role":            role,
	}, "ssh to "+target+" as "+principal)
	if err != nil {
		return err
	}
	resp, err := c.do(http.MethodPost, "ssh/sign/"+role, token,
		map[string]interface{}{
			"public_key":       publicKey,
			"cert_type":        "user",
			"valid_principals": principal,
		})
	if err != nil {
		return err
	}
	data, _ := resp["data"].(map[string]interface{})
	signed, _ := data["signed_key"].(string)
	if signed == "" {
		return errors.New("ssh sign returned no certificate")
	}
	certPath := keyPath + "-cert.pub"
	if err := os.WriteFile(certPath, []byte(signed+"\n"), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("ssh",
		sshArgs(keyPath, certPath, principal, target, rest)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func main() {
	if err := run(os.Args[1:], os.Geteuid()); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fatal(err)
	}
}

// run is main with injectable arguments and user id.
// Tests drive the root refusal paths through it.
func run(args []string, euid int) error {
	fs := flag.NewFlagSet("bao-approval-helper", flag.ContinueOnError)
	configPath := fs.String("config", "", "config file path, agent subcommands only")
	scope := fs.String("scope", "", "scope override")
	role := fs.String("role", "", "role override")
	principal := fs.String("principal", "", "ssh principal")
	namespace := fs.String("namespace", "", "kubernetes namespace")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr,
			"usage: bao-approval-helper [-config path] kubectl|priv -- cmd...|ssh -principal user host [cmd...]")
	}
	// Flags may sit before or after the subcommand name
	// in kubectl exec config. Parse in two passes.
	// The scan skips flag values, so -scope ssh before
	// the ssh subcommand splits at the right place.
	var rest []string
	args, rest = splitSubcommand(args)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(rest) == 0 {
		fs.Usage()
		return errors.New("a subcommand is required")
	}
	sub, subArgs := rest[0], rest[1:]
	// Second pass for flags after the subcommand, until
	// a bare -- or the first positional argument.
	var positional []string
	for i := 0; i < len(subArgs); i++ {
		if subArgs[i] == "--" {
			positional = append(positional, subArgs[i+1:]...)
			break
		}
		if strings.HasPrefix(subArgs[i], "-") {
			if err := fs.Parse(subArgs[i:]); err != nil {
				return err
			}
			positional = append(positional, fs.Args()...)
			break
		}
		positional = append(positional, subArgs[i:]...)
		break
	}
	if euid == 0 && sub != "priv" {
		return errors.New("only priv may run as root")
	}
	if euid == 0 && (*scope != "" || *role != "" || *principal != "" || *namespace != "") {
		return errors.New("priv scope comes from the fixed config: override flags are refused as root")
	}
	// Resolve the config path before any file read. Root
	// and priv get the fixed path or a refusal.
	path, err := resolveConfigPath(sub, *configPath,
		os.Getenv("BAO_APPROVAL_CONFIG"), euid)
	if err != nil {
		return err
	}
	if euid == 0 {
		if err := checkRootOwned(path); err != nil {
			return err
		}
		if err := checkRootOwned(filepath.Dir(path)); err != nil {
			return err
		}
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	switch sub {
	case "kubectl":
		s, r := *scope, *role
		if s == "" {
			s = cfg.KubectlScope
		}
		if r == "" {
			r = cfg.KubernetesRole
		}
		if s == "" || r == "" {
			return errors.New("kubectl needs a scope and a role")
		}
		ns := *namespace
		if ns == "" {
			ns = cfg.KubernetesNamespace
		}
		out, err := c.kubectlCredential(s, r, ns)
		if err != nil {
			return err
		}
		fmt.Println(string(out))
	case "priv":
		return runPriv(cfg, c, positional)
	case "ssh":
		if *principal == "" || len(positional) == 0 {
			return errors.New("ssh needs -principal and a target host")
		}
		return runSSH(cfg, c, *principal, positional[0], positional[1:])
	}
	return nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "bao-approval-helper:", err)
	os.Exit(1)
}

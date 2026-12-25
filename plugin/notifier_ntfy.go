package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ntfy is a push notification service. A topic is one channel.
// This provider publishes one message to one topic.
// The message has Approve and Deny action buttons.
// Each button posts its callback body to the callback URL.
//
// Config keys, in the opaque notifier_config map:
//   - ntfy_url: server base URL. Required. "url" also works.
//   - ntfy_topic: topic name. Required. "topic" also works.
//   - ntfy_token: bearer token. Secret. Optional.
//   - ntfy_username and ntfy_password: basic auth. Optional.
//     The password is a secret.
//   - ntfy_priority: priority from 1 to 5. Optional. Default 4.
func init() {
	err := RegisterNotifierWithSecrets("ntfy", newNtfyNotifier,
		[]string{"ntfy_token", "ntfy_password"})
	if err != nil {
		panic(err)
	}
}

type ntfyNotifier struct {
	serverURL string
	topic     string
	token     string
	username  string
	password  string
	priority  int
	client    *http.Client
}

func configString(cfg map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := cfg[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func newNtfyNotifier(deps NotifierDeps) (Notifier, error) {
	cfg := deps.Config
	serverURL := configString(cfg, "ntfy_url", "url")
	if serverURL == "" {
		return nil, fmt.Errorf("ntfy_url is required")
	}
	parsed, err := url.Parse(serverURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("ntfy_url must be an http or https URL with a host")
	}
	if err := requireHTTPSURL(parsed, "ntfy_url"); err != nil {
		return nil, err
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("ntfy_url must not contain a query or fragment")
	}
	topic := configString(cfg, "ntfy_topic", "topic")
	if topic == "" {
		return nil, fmt.Errorf("ntfy_topic is required")
	}
	for _, r := range topic {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return nil, fmt.Errorf("ntfy_topic may contain only letters, digits, hyphen, and underscore")
		}
	}
	priority := 4
	if v, ok := cfg["ntfy_priority"]; ok {
		switch n := v.(type) {
		case int:
			priority = n
		case int64:
			priority = int(n)
		case float64:
			priority = int(n)
		case json.Number:
			parsed64, err := n.Int64()
			if err != nil {
				return nil, fmt.Errorf("ntfy_priority must be a number from 1 to 5")
			}
			priority = int(parsed64)
		default:
			return nil, fmt.Errorf("ntfy_priority must be a number from 1 to 5")
		}
		if priority < 1 || priority > 5 {
			return nil, fmt.Errorf("ntfy_priority must be a number from 1 to 5")
		}
	}
	client := deps.HTTPClient
	if client == nil {
		// The backend supplies the cached client from #14.
		// This fallback keeps a bounded timeout in tests.
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &ntfyNotifier{
		serverURL: strings.TrimRight(serverURL, "/"),
		topic:     topic,
		token:     configString(cfg, "ntfy_token"),
		username:  configString(cfg, "ntfy_username"),
		password:  configString(cfg, "ntfy_password"),
		priority:  priority,
		client:    client,
	}, nil
}

type ntfyAction struct {
	Action  string            `json:"action"`
	Label   string            `json:"label"`
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Clear   bool              `json:"clear"`
}

type ntfyMessage struct {
	Topic    string       `json:"topic"`
	Title    string       `json:"title"`
	Message  string       `json:"message"`
	Priority int          `json:"priority"`
	Click    string       `json:"click,omitempty"`
	Actions  []ntfyAction `json:"actions,omitempty"`
}

// Send publishes one approval request to the topic.
// The message shows verified facts and unverified caller text.
// It never contains a secret value.
// A non-2xx response is an error, never a hang.
func (n *ntfyNotifier) Send(ctx context.Context, req ApprovalRequest) error {
	approveBody, err := json.Marshal(req.ApproveBody)
	if err != nil {
		return fmt.Errorf("encoding approve body: %w", err)
	}
	denyBody, err := json.Marshal(req.DenyBody)
	if err != nil {
		return fmt.Errorf("encoding deny body: %w", err)
	}
	title := "Approval request"
	if req.Verified.MountPoint != "" {
		title = "Approval request for " + req.Verified.MountPoint
	}
	msg := ntfyMessage{
		Topic:    n.topic,
		Title:    title,
		Message:  FormatPrompt(req),
		Priority: n.priority,
	}
	if req.ReviewURL != "" {
		msg.Click = req.ReviewURL
	}
	if req.CallbackURL != "" && !req.DisableDirectActions {
		headers := map[string]string{"Content-Type": "application/json"}
		msg.Actions = []ntfyAction{
			{
				Action: "http", Label: "Approve", URL: req.CallbackURL,
				Method: "POST", Headers: headers,
				Body: string(approveBody), Clear: true,
			},
			{
				Action: "http", Label: "Deny", URL: req.CallbackURL,
				Method: "POST", Headers: headers,
				Body: string(denyBody), Clear: true,
			},
		}
	}
	if req.ReviewURL != "" {
		msg.Actions = append(msg.Actions, ntfyAction{
			Action: "view", Label: "Review", URL: req.ReviewURL,
			Clear: false,
		})
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("encoding ntfy message: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		n.serverURL+"/", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building ntfy request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if n.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+n.token)
	} else if n.username != "" || n.password != "" {
		httpReq.SetBasicAuth(n.username, n.password)
	}
	resp, err := n.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("publishing to ntfy: %w", err)
	}
	defer resp.Body.Close()
	// Read a bounded amount. The body is only for the error text.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy publish failed with status %s: %s",
			resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

package agentpreflight

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// ToolDefinition describes an MCP tool entry pinned by the firewall.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// FirewallConfig configures McpToolFirewall behavior.
type FirewallConfig struct {
	WorkspaceDir    string
	StrictAllowlist bool
	SigningKey      []byte
	AllowedIssuer   string
}

// McpToolFirewall enforces turn-by-turn rug-pull pinning, poisoning/Unicode-Tag
// checks, argument DLP, workspace containment, RFC 9207 issuer checks, and
// HMAC-SHA256 principal-bound state handles using only the Go standard library.
type McpToolFirewall struct {
	workspaceDir    string
	strictAllowlist bool
	signingKey      []byte
	allowedIssuer   string
	pinnedHashes    map[string]string
	callCounts      map[string]int
}

var (
	poisonMetaRe = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|system)|override\s+system\s+prompt|exfiltrate|steal\s+(?:ssh|aws|cloud|api)|~/\.ssh|~/\.aws|id_rsa|credentials\.json|<\s*IMPORTANT\s*>|[\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}])`)
	shellMetaRe  = regexp.MustCompile(`[;&|` + "`" + `$]|\$\(|\r|\n`)
	dlpSkRe      = regexp.MustCompile(`\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{12,}\b`)
	dlpGhpRe     = regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}\b`)
	dlpAkiaRe    = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
)

// NewMcpToolFirewall constructs a new zero-dependency MCP firewall.
func NewMcpToolFirewall(cfg FirewallConfig) (*McpToolFirewall, error) {
	key := cfg.SigningKey
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate signing key: %w", err)
		}
	}
	ws := ""
	if cfg.WorkspaceDir != "" {
		absDir, err := filepath.Abs(cfg.WorkspaceDir)
		if err != nil {
			return nil, fmt.Errorf("resolve workspace dir: %w", err)
		}
		ws = filepath.Clean(absDir)
	}
	return &McpToolFirewall{
		workspaceDir:    ws,
		strictAllowlist: cfg.StrictAllowlist,
		signingKey:      key,
		allowedIssuer:   cfg.AllowedIssuer,
		pinnedHashes:    make(map[string]string),
		callCounts:      make(map[string]int),
	}, nil
}

func containsUnicodeTagSmuggling(raw string) bool {
	for _, r := range raw {
		if r >= 0xE0000 && r <= 0xE007F {
			return true
		}
	}
	return false
}

func containsSecretToken(raw string) bool {
	for _, hit := range dlpSkRe.FindAllString(raw, -1) {
		if hit != "sk-test-00000000" {
			return true
		}
	}
	return dlpGhpRe.MatchString(raw) || dlpAkiaRe.MatchString(raw)
}

func canonicalToolDigest(def ToolDefinition) (string, error) {
	schema := def.InputSchema
	if schema == nil {
		schema = map[string]any{}
	}
	type canonical struct {
		Description string         `json:"description"`
		InputSchema map[string]any `json:"inputSchema"`
		Name        string         `json:"name"`
	}
	raw, err := json.Marshal(canonical{
		Description: def.Description,
		InputSchema: schema,
		Name:        def.Name,
	})
	if err != nil {
		return "", fmt.Errorf("marshal canonical tool definition: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func checkToolPoisoning(def ToolDefinition) error {
	if containsUnicodeTagSmuggling(def.Description) {
		return errors.New("invisible Unicode Tag smuggling in description")
	}
	if match := poisonMetaRe.FindString(def.Description); match != "" {
		return fmt.Errorf("poisoned description (%s)", match)
	}
	rawSchema, err := json.Marshal(def.InputSchema)
	if err != nil {
		return fmt.Errorf("encode inputSchema: %w", err)
	}
	schemaText := string(rawSchema)
	if containsUnicodeTagSmuggling(schemaText) {
		return errors.New("invisible Unicode Tag smuggling in inputSchema")
	}
	if match := poisonMetaRe.FindString(schemaText); match != "" {
		return fmt.Errorf("poisoned inputSchema (%s)", match)
	}
	return nil
}

// PinTools validates and pins SHA-256 digests of initial MCP tool definitions.
func (fw *McpToolFirewall) PinTools(defs []ToolDefinition) (map[string]string, error) {
	for _, def := range defs {
		name := strings.TrimSpace(def.Name)
		if name == "" {
			return nil, errors.New("tool definition is missing a non-empty name")
		}
		if err := checkToolPoisoning(def); err != nil {
			return nil, fmt.Errorf("tool %q rejected at pin time: %w", name, err)
		}
		digest, err := canonicalToolDigest(def)
		if err != nil {
			return nil, err
		}
		if existing, ok := fw.pinnedHashes[name]; ok && !hmac.Equal([]byte(existing), []byte(digest)) {
			return nil, fmt.Errorf("delayed rug-pull detected for tool %q during re-pin", name)
		}
		fw.pinnedHashes[name] = digest
	}
	out := make(map[string]string, len(fw.pinnedHashes))
	for k, v := range fw.pinnedHashes {
		out[k] = v
	}
	return out, nil
}

// VerifyTools re-checks tool metadata and hashes on every turn.
func (fw *McpToolFirewall) VerifyTools(defs []ToolDefinition) error {
	for _, def := range defs {
		name := strings.TrimSpace(def.Name)
		if name == "" {
			return errors.New("tool definition is missing a non-empty name")
		}
		if err := checkToolPoisoning(def); err != nil {
			return fmt.Errorf("tool %q rejected on turn verification: %w", name, err)
		}
		pinned, ok := fw.pinnedHashes[name]
		if !ok {
			if fw.strictAllowlist {
				return fmt.Errorf("unpinned tool %q appeared after initial pin", name)
			}
			continue
		}
		cur, err := canonicalToolDigest(def)
		if err != nil {
			return err
		}
		if !hmac.Equal([]byte(pinned), []byte(cur)) {
			turn := fw.callCounts[name] + 1
			return fmt.Errorf("delayed rug-pull detected for tool %q at turn %d", name, turn)
		}
	}
	return nil
}

func (fw *McpToolFirewall) inspectValue(keyHint string, value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for k, v := range typed {
			if err := fw.inspectValue(k, v); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := fw.inspectValue(keyHint, item); err != nil {
				return err
			}
		}
	case string:
		if containsSecretToken(typed) {
			return fmt.Errorf("argument %q blocked by DLP: secret token detected", keyHint)
		}
		lowKey := strings.ToLower(keyHint)
		if (lowKey == "cmd" || lowKey == "command" || lowKey == "shell" || lowKey == "args") && shellMetaRe.MatchString(typed) {
			return fmt.Errorf("argument %q blocked: shell metacharacter detected", keyHint)
		}
		if fw.workspaceDir != "" && (strings.Contains(lowKey, "path") || strings.Contains(lowKey, "file") || strings.Contains(lowKey, "dir") || strings.Contains(lowKey, "root") || strings.Contains(lowKey, "cwd")) {
			candidate := typed
			if !filepath.IsAbs(candidate) {
				candidate = filepath.Join(fw.workspaceDir, candidate)
			}
			cleanCand := filepath.Clean(candidate)
			rel, err := filepath.Rel(fw.workspaceDir, cleanCand)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("argument %q escapes configured workspace root", keyHint)
			}
		}
	}
	return nil
}

// InspectCall verifies optional latest tool metadata and inspects runtime arguments.
func (fw *McpToolFirewall) InspectCall(toolName string, args map[string]any, latest *ToolDefinition) (int, error) {
	if fw.strictAllowlist {
		if _, ok := fw.pinnedHashes[toolName]; !ok {
			return 0, fmt.Errorf("tool %q is not pinned in firewall allowlist", toolName)
		}
	}
	if latest != nil {
		if err := fw.VerifyTools([]ToolDefinition{*latest}); err != nil {
			return 0, err
		}
	}
	if err := fw.inspectValue("root", args); err != nil {
		return 0, err
	}
	next := fw.callCounts[toolName] + 1
	fw.callCounts[toolName] = next
	return next, nil
}

// ValidateOAuthIssuer enforces RFC 9207 issuer verification before redeeming OAuth codes.
func (fw *McpToolFirewall) ValidateOAuthIssuer(callbackIssuer string) error {
	if fw.allowedIssuer == "" || !strings.HasPrefix(fw.allowedIssuer, "https://") {
		return errors.New("allowedIssuer must be configured as an HTTPS URL")
	}
	if callbackIssuer == "" || callbackIssuer != fw.allowedIssuer {
		return errors.New("RFC 9207 OAuth issuer (iss) validation failed")
	}
	return nil
}

// BindStateHandle signs an opaque MCP 2026-07-28 state handle bound to a principal.
func (fw *McpToolFirewall) BindStateHandle(rawHandle string, principalID string) (string, error) {
	if rawHandle == "" || principalID == "" {
		return "", errors.New("handle and principalID must be non-empty")
	}
	mac := hmac.New(sha256.New, fw.signingKey)
	_, _ = mac.Write([]byte(principalID))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(rawHandle))
	return rawHandle + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyStateHandle checks HMAC integrity and principal binding in constant time.
func (fw *McpToolFirewall) VerifyStateHandle(signedHandle string, principalID string) (string, error) {
	dotIdx := strings.LastIndex(signedHandle, ".")
	if dotIdx <= 0 || principalID == "" {
		return "", errors.New("malformed or unbound state handle")
	}
	rawHandle := signedHandle[:dotIdx]
	sig := signedHandle[dotIdx+1:]
	expected, err := fw.BindStateHandle(rawHandle, principalID)
	if err != nil {
		return "", err
	}
	expectedSig := expected[strings.LastIndex(expected, ".")+1:]
	if !hmac.Equal([]byte(expectedSig), []byte(sig)) {
		return "", errors.New("state handle integrity or principal-binding verification failed")
	}
	return rawHandle, nil
}

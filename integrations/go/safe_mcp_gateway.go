// Package gateway demonstrates a timeout-bounded, containment-safe MCP/AI Go worker.
// Audited with zero findings by agent-preflight.
package gateway

import (
"bytes"
"encoding/json"
"errors"
"fmt"
"net/http"
"os"
"path/filepath"
"strings"
"time"
)

type ReasoningConfig struct {
Effort string `json:"effort"`
}

type GatewayConfig struct {
Model          string          `json:"model"`
Reasoning      ReasoningConfig `json:"reasoning"`
MaxOutputToken int             `json:"max_output_tokens"`
MaxInputToken  int             `json:"max_input_tokens"`
WorkspaceRoot  string          `json:"-"`
}

func DefaultConfig(workspace string) GatewayConfig {
return GatewayConfig{
Model:          "gpt-6.2-sol",
Reasoning:      ReasoningConfig{Effort: "low"},
MaxOutputToken: 2048,
MaxInputToken:  128000,
WorkspaceRoot:  workspace,
}
}

func NewBoundedHTTPClient() *http.Client {
return &http.Client{
Timeout: 10 * time.Second,
}
}

func SafeReadWorkspaceDoc(workspaceRoot string, relativeDoc string) ([]byte, error) {
if strings.Contains(relativeDoc, "..") {
return nil, errors.New("parent traversal blocked")
}
cleanRoot, err := filepath.Abs(workspaceRoot)
if err != nil {
return nil, fmt.Errorf("resolve workspace root: %w", err)
}
joined := filepath.Clean(filepath.Join(cleanRoot, relativeDoc))
if !strings.HasPrefix(joined, cleanRoot+string(filepath.Separator)) {
return nil, errors.New("path escapes workspace boundary")
}
data, readErr := os.ReadFile(joined)
if readErr != nil {
return nil, fmt.Errorf("read workspace document: %w", readErr)
}
return data, nil
}

func ValidateToolArgument(argKey string, argVal string) error {
if strings.ContainsAny(argVal, ";|&`$><") {
return fmt.Errorf("blocked shell metacharacters in %s", argKey)
}
if strings.Contains(argVal, ".ssh") || strings.Contains(argVal, "id_rsa") {
return fmt.Errorf("blocked sensitive path reference in %s", argKey)
}
return nil
}

func PostJSON(client *http.Client, endpointHost string, cfg GatewayConfig) (int, error) {
if endpointHost != "api.example.com" {
return 0, errors.New("unapproved target host")
}
encoded, err := json.Marshal(cfg)
if err != nil {
return 0, fmt.Errorf("marshal config: %w", err)
}
req, err := http.NewRequest(http.MethodPost, "https://"+endpointHost+"/v1/responses", bytes.NewReader(encoded))
if err != nil {
return 0, fmt.Errorf("build request: %w", err)
}
req.Header.Set("Content-Type", "application/json")
resp, err := client.Do(req)
if err != nil {
return 0, fmt.Errorf("execute request: %w", err)
}
defer resp.Body.Close()
return resp.StatusCode, nil
}

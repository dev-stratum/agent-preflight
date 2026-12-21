package agentpreflight

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ToolCallDraft holds a fully terminated, JSON-validated tool call.
type ToolCallDraft struct {
	CallID    string
	Name      string
	Arguments map[string]any
}

// StreamGateResult holds validated streamed tool calls.
type StreamGateResult struct {
	Completed bool
	Provider  string
	Calls     []ToolCallDraft
}

type draftSlot struct {
	callID string
	name   string
	parts  strings.Builder
}

// StreamToolCallGate buffers streaming tool-call deltas and fails closed on truncation.
type StreamToolCallGate struct {
	maxBytes     int
	buffered     int
	slots        map[string]*draftSlot
	order        []string
	seenTerminal bool
	provider     string
}

// NewStreamToolCallGate constructs a fail-closed streaming tool-call gate.
func NewStreamToolCallGate(maxBufferBytes int) *StreamToolCallGate {
	if maxBufferBytes <= 0 {
		maxBufferBytes = 1048576
	}
	return &StreamToolCallGate{
		maxBytes: maxBufferBytes,
		slots:    make(map[string]*draftSlot),
		provider: "generic",
	}
}

func (g *StreamToolCallGate) slotFor(key string) *draftSlot {
	if s, ok := g.slots[key]; ok {
		return s
	}
	s := &draftSlot{callID: key}
	g.slots[key] = s
	g.order = append(g.order, key)
	return s
}

func (g *StreamToolCallGate) appendChunk(s *draftSlot, chunk string) error {
	g.buffered += len(chunk)
	if g.buffered > g.maxBytes {
		return errors.New("streamed tool-call arguments exceeded max buffer limit")
	}
	s.parts.WriteString(chunk)
	return nil
}

// Feed ingests one parsed OpenAI Chat/Responses, Anthropic, or MCP stream event.
func (g *StreamToolCallGate) Feed(event map[string]any) error {
	evType, _ := event["type"].(string)
	switch evType {
	case "response.output_item.added", "response.function_call_arguments.delta", "response.function_call_arguments.done":
		g.provider = "openai-responses"
		key, _ := event["item_id"].(string)
		if key == "" {
			key, _ = event["call_id"].(string)
		}
		if key == "" {
			key = "default"
		}
		slot := g.slotFor(key)
		if itemMap, ok := event["item"].(map[string]any); ok {
			if name, okN := itemMap["name"].(string); okN && name != "" {
				slot.name = name
			}
		}
		if evType == "response.function_call_arguments.delta" {
			if delta, ok := event["delta"].(string); ok {
				return g.appendChunk(slot, delta)
			}
		} else if evType == "response.function_call_arguments.done" && slot.parts.Len() == 0 {
			if argsStr, ok := event["arguments"].(string); ok {
				return g.appendChunk(slot, argsStr)
			}
		}
		return nil
	case "response.completed", "response.done":
		g.provider = "openai-responses"
		g.seenTerminal = true
		return nil
	case "content_block_start", "content_block_delta":
		g.provider = "anthropic"
		idxVal := event["index"]
		idxKey := fmt.Sprintf("block_%v", idxVal)
		if evType == "content_block_start" {
			if blk, ok := event["content_block"].(map[string]any); ok && blk["type"] == "tool_use" {
				slot := g.slotFor(idxKey)
				if idStr, okID := blk["id"].(string); okID && idStr != "" {
					slot.callID = idStr
				}
				if nm, okN := blk["name"].(string); okN {
					slot.name = nm
				}
			}
		} else if deltaMap, ok := event["delta"].(map[string]any); ok && deltaMap["type"] == "input_json_delta" {
			if partial, okP := deltaMap["partial_json"].(string); okP {
				return g.appendChunk(g.slotFor(idxKey), partial)
			}
		}
		return nil
	case "message_stop":
		g.provider = "anthropic"
		g.seenTerminal = true
		return nil
	}

	if choices, ok := event["choices"].([]any); ok && len(choices) > 0 {
		g.provider = "openai-chat"
		if first, okF := choices[0].(map[string]any); okF {
			if finish, okFin := first["finish_reason"].(string); okFin {
				if finish == "tool_calls" || finish == "stop" || finish == "function_call" {
					g.seenTerminal = true
				}
			}
		}
	}
	return nil
}

// Finalize verifies terminal completion and JSON object validity.
func (g *StreamToolCallGate) Finalize() (StreamGateResult, error) {
	if !g.seenTerminal {
		return StreamGateResult{}, errors.New("stream ended before emitting a terminal completion event")
	}
	calls := make([]ToolCallDraft, 0, len(g.order))
	for _, key := range g.order {
		slot := g.slots[key]
		if strings.TrimSpace(slot.name) == "" {
			return StreamGateResult{}, fmt.Errorf("tool call %q is missing a function name", key)
		}
		raw := strings.TrimSpace(slot.parts.String())
		if raw == "" {
			raw = "{}"
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			return StreamGateResult{}, fmt.Errorf("tool call %q has truncated or invalid JSON: %w", slot.name, err)
		}
		if decoded == nil {
			return StreamGateResult{}, fmt.Errorf("tool call %q arguments must decode to a JSON object", slot.name)
		}
		calls = append(calls, ToolCallDraft{
			CallID:    slot.callID,
			Name:      slot.name,
			Arguments: decoded,
		})
	}
	return StreamGateResult{
		Completed: true,
		Provider:  g.provider,
		Calls:     calls,
	}, nil
}

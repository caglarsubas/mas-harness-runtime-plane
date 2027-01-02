package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/strict"
)

// passages gives the words of the sources that an answer of this session
// named. The page can't name a source itself. The knowledge service asks for
// the person's permission at each call, and the words are kept nowhere here.
func (c *call) passages(s *session, taskID string) {
	s.mu.Lock()
	var refs []any
	for _, t := range s.tasks {
		if t.id == taskID {
			refs = t.refs
		}
	}
	s.mu.Unlock()
	if len(refs) == 0 {
		c.fail(notFound)
		return
	}
	ctx, cancel := context.WithTimeout(c.r.Context(), c.g.c.CallLimit)
	defer cancel()
	words, err := c.g.resolve(ctx, c.person, c.correlation, refs)
	if err != nil {
		c.g.note(c.correlation, "passages not given", "taskId", taskID, "reason", err.Error())
		c.fail(sourceServiceAway)
		return
	}
	writeJSON(c.w, 200, map[string]any{"taskId": taskID, "passages": words})
}

func (g *Gateway) resolve(ctx context.Context, who identity.Person, correlation string, refs []any) ([]any, error) {
	body, err := json.Marshal(map[string]any{"schemaVersion": "harness.planeon.ai/resolve-request/v1alpha1", "references": refs})
	if err != nil {
		return nil, away("REFERENCES_REFUSED")
	}
	r, err := g.ours(ctx, "POST", g.c.PassagesURL+"/knowledge/v1/passages:resolve", correlation, body)
	if err != nil {
		var a away
		if errors.As(err, &a) {
			return nil, a
		}
		return nil, away("PASSAGES_AWAY")
	}
	key, err := g.c.PassagesKey()
	if err != nil {
		return nil, away("PASSAGES_KEY_NOT_READ")
	}
	r.Header.Set("Planeon-Workload-Token", key)
	r.Header.Set("Planeon-Asked-By", who.ShortID()) // PROVISIONAL: stated, not proven
	status, b, err := g.send(r, 4<<20)
	if err != nil {
		return nil, away("PASSAGES_AWAY")
	}
	if status != 200 {
		return nil, away("PASSAGES_STATUS_" + strconv.Itoa(status))
	}
	m, err := strict.Object(b)
	results, _ := m["results"].([]any)
	if err != nil || len(m) != 1 || len(results) != len(refs) {
		return nil, away("PASSAGES_ANSWER_REFUSED")
	}
	out := make([]any, len(refs))
	for i, x := range results {
		if out[i] = readPassage(x, refs[i]); out[i] == nil {
			return nil, away("PASSAGES_ANSWER_REFUSED")
		}
	}
	return out, nil
}

// readPassage reads one result; nil if it can't be believed. No right, withdrawn,
// unknown and not fitting are one word for the page.
func readPassage(result, reference any) any {
	r, _ := result.(map[string]any)
	if why, there := r["reasonCode"]; there {
		if _, ok := r["retryable"].(bool); !ok || len(r) != 2 || why != "PASSAGE_NOT_AVAILABLE" && why != "PASSAGE_MISMATCH" {
			return nil
		}
		return map[string]any{"state": "NOT_AVAILABLE"}
	}
	text, _ := r["text"].(string)
	_, ok := r["newerVersionAccepted"].(bool)
	sum := sha256.Sum256([]byte(text))
	ref, _ := reference.(map[string]any)
	if !ok || len(r) != 3 || r["state"] != "CURRENT" && r["state"] != "SUPERSEDED" || text == "" || ref["passageDigest"] != "sha256:"+hex.EncodeToString(sum[:]) {
		return nil
	}
	return map[string]any{"state": r["state"], "text": text}
}

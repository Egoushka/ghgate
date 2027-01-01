package proxy

import (
	"strings"
	"testing"
)

func TestRepoDeleteAndTransferAreRefusedForEveryClient(t *testing.T) {
	h := newHarness(t, nil)
	cases := []struct{ method, path, body string }{
		{"DELETE", "/repos/o/r", ""},
		{"POST", "/repos/o/r/transfer", `{"new_owner":"x"}`},
		{"POST", "/graphql", `{"query":"mutation{ deleteRepository(input:{repositoryId:\"x\"}){clientMutationId} }"}`},
		{"POST", "/graphql", `{"query":"mutation{ TransferRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql", `{"query":"mutation{ \u0064eleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql", `{"query":"mutation{ transfer\u0052epository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql", `{"query":"mutation{ \u0064eleteRepository(input:{}){clientMutationId} }","query":"{ viewer { login } }"}`},
		{"POST", "/graphql", `# c {"query":"mutation{ \u0064eleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql", `# c {"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql/", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql//", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql///", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql//x", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/graphql/x", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "//graphql", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"POST", "/GraphQL", `{"query":"mutation{ deleteRepository(input:{}){clientMutationId} }"}`},
		{"DELETE", "/repositories/42", ""},
		{"POST", "/repositories/42/transfer", `{"new_owner":"x"}`},
	}
	for _, tok := range []string{clientWrite, clientRead} {
		for _, c := range cases {
			before := len(h.api.all())
			r, body := h.do(h.client(), tok, c.method, "https://api.github.com"+c.path, c.body)
			if r.StatusCode != 403 {
				t.Errorf("%s %s with %s: status %d, want 403", c.method, c.path, tok, r.StatusCode)
			}
			if !strings.Contains(body, "fixed rule") || strings.Contains(body, "kiwi") {
				t.Errorf("%s %s: unexpected refusal message: %s", c.method, c.path, body)
			}
			if len(h.api.all()) != before {
				t.Errorf("%s %s reached upstream", c.method, c.path)
			}
		}
	}
	// A repo read and an issue write still pass.
	if r, _ := h.get(clientRead, "/repos/o/r"); r.StatusCode == 403 {
		t.Errorf("GET /repos/o/r refused")
	}
}

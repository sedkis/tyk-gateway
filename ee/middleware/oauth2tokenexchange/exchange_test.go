//go:build ee || dev

package oauth2tokenexchange

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/oauth2common"
)

func activePrimitive(audience string) *oas.MCPPrimitive {
	enabled := true
	p := &oas.MCPPrimitive{}
	p.Exchange = &oas.OAuth2Exchange{Enabled: &enabled, Audience: audience}
	return p
}

func TestFindActivePrimitive_ToolLookup(t *testing.T) {
	mw := &oas.Middleware{
		McpTools: oas.MCPPrimitives{"search": activePrimitive("https://tool-api")},
	}
	got := findActivePrimitive(mw, "search", mcp.PrimitiveTypeTool)
	require.NotNil(t, got)
	assert.Equal(t, "https://tool-api", got.Exchange.Audience)
}

func TestFindActivePrimitive_PromptLookup(t *testing.T) {
	mw := &oas.Middleware{
		McpPrompts: oas.MCPPrimitives{"search": activePrimitive("https://prompt-api")},
	}
	got := findActivePrimitive(mw, "search", mcp.PrimitiveTypePrompt)
	require.NotNil(t, got)
	assert.Equal(t, "https://prompt-api", got.Exchange.Audience)
}

// TestFindActivePrimitive_SameNameCollision is the regression guard for the bug
// Andrei identified: a tool and a prompt sharing the same name must not collide.
// Querying by type "prompt" must return nil when only the tool has active exchange.
func TestFindActivePrimitive_SameNameCollision(t *testing.T) {
	mw := &oas.Middleware{
		McpTools:   oas.MCPPrimitives{"search": activePrimitive("https://tool-api")},
		McpPrompts: oas.MCPPrimitives{"search": &oas.MCPPrimitive{}}, // no active exchange
	}

	tool := findActivePrimitive(mw, "search", mcp.PrimitiveTypeTool)
	require.NotNil(t, tool, "tool lookup must return the tool primitive")

	prompt := findActivePrimitive(mw, "search", mcp.PrimitiveTypePrompt)
	assert.Nil(t, prompt, "prompt lookup must not return the tool primitive")
}

func TestFindActivePrimitive_BothActive_TypeSelects(t *testing.T) {
	mw := &oas.Middleware{
		McpTools:   oas.MCPPrimitives{"search": activePrimitive("https://tool-api")},
		McpPrompts: oas.MCPPrimitives{"search": activePrimitive("https://prompt-api")},
	}

	tool := findActivePrimitive(mw, "search", mcp.PrimitiveTypeTool)
	require.NotNil(t, tool)
	assert.Equal(t, "https://tool-api", tool.Exchange.Audience)

	prompt := findActivePrimitive(mw, "search", mcp.PrimitiveTypePrompt)
	require.NotNil(t, prompt)
	assert.Equal(t, "https://prompt-api", prompt.Exchange.Audience)
}

func TestFindActivePrimitive_UnknownType_FallbackSearchesAll(t *testing.T) {
	mw := &oas.Middleware{
		McpTools: oas.MCPPrimitives{"search": activePrimitive("https://tool-api")},
	}
	got := findActivePrimitive(mw, "search", "")
	require.NotNil(t, got, "unknown type falls back to searching all maps")
}

// TestFetchExchangedToken_CacheKeyedOnRawToken pins that the exchange cache
// is keyed on the exact inbound token, not on its unverified claims: a forged
// token naming another user's iss/sub must miss the cache and reach the IdP.
func TestFetchExchangedToken_CacheKeyedOnRawToken(t *testing.T) {
	const genuine = "genuine-alice-token"
	var calls []string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		assertion := r.PostForm.Get("assertion")
		calls = append(calls, assertion)
		w.Header().Set("Content-Type", "application/json")
		if assertion != genuine {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad signature"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"alice-exchanged","expires_in":300}`))
	}))
	t.Cleanup(idp.Close)

	provider := &oas.OAuth2TokenExchangeProvider{
		Name:          "corp-idp",
		GrantType:     oas.OAuth2ProviderGrantJWTBearer,
		TokenEndpoint: idp.URL + "/token",
		ClientAuth:    &oas.OAuth2ClientAuth{Method: oas.OAuth2ClientAuthPost, ClientID: "cid", ClientSecret: "s"},
		Cache:         &oas.OAuth2ExchangeCache{Enabled: true},
	}
	target := &oauth2common.Target{Audience: "api://mail", Scopes: []string{"Mail.Read"}}

	m := &Middleware{Base: newFakeBase(), Spec: model.MergedAPI{OAS: &oas.OAS{}}}
	m.Cache = newSingleFlightCache(&fakeCache{items: map[string]string{}})

	claims := jwt.MapClaims{oas.OAuth2ClaimIss: "https://login.acme.example", oas.OAuth2ClaimSub: "alice"}
	fetch := func(raw string) (string, bool, error) {
		st := &oauth2common.State{APIID: "mail-api", Claims: claims, RawToken: raw}
		return m.fetchExchangedToken(httptest.NewRequest(http.MethodGet, "/", nil), st, provider, target)
	}

	tok, hit, err := fetch(genuine)
	require.NoError(t, err)
	assert.False(t, hit)
	assert.Equal(t, "alice-exchanged", tok)

	tok, hit, err = fetch(genuine)
	require.NoError(t, err)
	assert.True(t, hit, "the same inbound token must still be served from cache")
	assert.Equal(t, "alice-exchanged", tok)

	tok, hit, err = fetch("forged-token-with-alice-claims")
	require.Error(t, err, "a forged token must not receive the cached exchange")
	assert.False(t, hit)
	assert.Empty(t, tok)

	assert.Equal(t, []string{genuine, "forged-token-with-alice-claims"}, calls,
		"the forged token must be sent to the IdP rather than served from cache")
}

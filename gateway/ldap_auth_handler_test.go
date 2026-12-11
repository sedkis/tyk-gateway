package gateway

import (
	"testing"

	"github.com/mavricknz/ldap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeLDAPSearcher struct {
	requests []*ldap.SearchRequest
	entries  []*ldap.Entry
}

func (f *fakeLDAPSearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.requests = append(f.requests, req)
	return &ldap.SearchResult{Entries: f.entries}, nil
}

func newLDAPEntry(dn, session string) *ldap.Entry {
	return &ldap.Entry{
		DN:         dn,
		Attributes: []*ldap.EntryAttribute{{Name: "tykSession", Values: []string{session}}},
	}
}

func Test_LDAPStorageHandler(t *testing.T) {
	newLDAPStorageHandler := func() *LDAPStorageHandler {
		return &LDAPStorageHandler{}
	}

	t.Run("SetKeyEx", func(t *testing.T) {
		t.Run("does not return error and logs warning", func(t *testing.T) {
			handler := newLDAPStorageHandler()
			err := handler.SetKeyEx("", "", 1)
			assert.NoError(t, err)
		})
	})

	t.Run("SetRawKeyEx", func(t *testing.T) {
		t.Run("does not return error and logs warning", func(t *testing.T) {
			handler := newLDAPStorageHandler()

			err := handler.SetRawKeyEx("", "", 1)
			assert.NoError(t, err)
		})
	})
	t.Run("GetKey", func(t *testing.T) {
		newHandler := func(entries ...*ldap.Entry) (*LDAPStorageHandler, *fakeLDAPSearcher) {
			searcher := &fakeLDAPSearcher{entries: entries}
			return &LDAPStorageHandler{
				BaseDN:               "dc=example,dc=com",
				SearchString:         "(tykKey=TYKKEYID)",
				SessionAttributeName: "tykSession",
				store:                searcher,
			}, searcher
		}

		t.Run("escapes filter special characters in the key", func(t *testing.T) {
			testCases := map[string]string{
				"abc123":      "(tykKey=abc123)",
				"***":         `(tykKey=\2a\2a\2a)`,
				"a*)(cn=*":    `(tykKey=a\2a\29\28cn=\2a)`,
				`a\b`:         `(tykKey=a\5cb)`,
				"a\x00b":      `(tykKey=a\00b)`,
				"*)(cn=admin": `(tykKey=\2a\29\28cn=admin)`,
			}

			for key, expectedFilter := range testCases {
				handler, searcher := newHandler()
				_, err := handler.GetKey(key)
				require.NoError(t, err)
				require.Len(t, searcher.requests, 1)
				assert.Equal(t, expectedFilter, searcher.requests[0].Filter)
				assert.Equal(t, 1, searcher.requests[0].SizeLimit)
			}
		})

		t.Run("returns session of single matching entry", func(t *testing.T) {
			handler, _ := newHandler(newLDAPEntry("cn=alice", `{"org_id":"1"}`))
			session, err := handler.GetKey("abc123")
			require.NoError(t, err)
			assert.Equal(t, `{"org_id":"1"}`, session)
		})

		t.Run("fails when more than one entry matches", func(t *testing.T) {
			handler, _ := newHandler(newLDAPEntry("cn=alice", "a"), newLDAPEntry("cn=bob", "b"))
			session, err := handler.GetKey("abc123")
			assert.Error(t, err)
			assert.Empty(t, session)
		})
	})
}

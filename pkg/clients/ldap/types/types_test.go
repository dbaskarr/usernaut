package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUIDFromManagerDN(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "foo", uidFromManagerDN("uid=foo,ou=users,dc=redhat,dc=com"))
	assert.Equal(t, "foo", uidFromManagerDN("foo"))
	assert.Equal(t, "", uidFromManagerDN(""))
}

func TestQueryMembers_PresentIn(t *testing.T) {
	t.Parallel()
	managers := QueryMembers{{UID: "alice"}, {UID: "bob"}}
	members := QueryMembers{{UID: "alice"}, {UID: "carol"}}
	assert.Equal(t, QueryMembers{{UID: "alice"}}, managers.PresentIn(members))
	assert.Empty(t, managers.PresentIn(nil))
}

func TestQueryMembers_HasReportsFor(t *testing.T) {
	t.Parallel()
	members := QueryMembers{
		{UID: "alice", Manager: "uid=pbhattac,ou=users,dc=redhat,dc=com"},
		{UID: "bob", Manager: "uid=otherboss,ou=users,dc=redhat,dc=com"},
	}
	assert.True(t, members.HasReportsFor("pbhattac"))
	assert.True(t, members.HasReportsFor("otherboss"))
	assert.False(t, members.HasReportsFor("nobody"))
	assert.False(t, members.HasReportsFor(""))
}

func TestQueryMembers_Managers(t *testing.T) {
	t.Parallel()
	members := QueryMembers{
		{UID: "alice", Manager: "uid=foo,ou=users,dc=redhat,dc=com"},
		{UID: "bob", Manager: "uid=otherboss,ou=users,dc=redhat,dc=com"},
		{UID: "carol", Manager: "uid=foo,ou=users,dc=redhat,dc=com"},
		{UID: "dave", Manager: ""},
	}
	got := members.Managers()
	assert.ElementsMatch(t, []string{"foo", "otherboss"}, got.UIDs())
}

func TestQueryMembers_Dedupe(t *testing.T) {
	t.Parallel()
	members := QueryMembers{
		{UID: "alice", Manager: "m1"},
		{UID: "bob"},
		{UID: "alice", Manager: "m2"},
		{UID: ""},
	}
	got := members.Dedupe()
	assert.Equal(t, QueryMembers{{UID: "alice", Manager: "m1"}, {UID: "bob"}}, got)
}

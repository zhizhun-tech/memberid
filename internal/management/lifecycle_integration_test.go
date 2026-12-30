//go:build integration

package management

import (
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestLifecycleManagementHTTP(t *testing.T) {
	f := newFixture(t)
	org, m := f.provision(t)
	path := "/api/v1/organizations/" + org.ID + "/members/" + m.ID + "/lifecycle"
	var state identity.LifecycleState
	f.call(t, "GET", path, "", 200, &state)
	if state.Authority != "local" || state.CreationSource != "local" {
		t.Fatal(state)
	}
	f.call(t, "POST", path+"/preview", `{"action":"assign","authority":"local","manualBlock":false}`, 400, nil)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE members SET external_departure=true,manual_block=true WHERE id=$1", m.ID); err != nil {
		t.Fatal(err)
	}
	f.call(t, "POST", path+"/preview", `{"action":"correct"}`, 400, nil)
	f.call(t, "POST", path+"/preview", `{"action":"rehire","groupIds":[]}`, 400, nil)
	var review identity.LifecycleReview
	f.call(t, "POST", path+"/preview", `{"action":"rehire"}`, 200, &review)
	if !review.Departed || review.Confirmation == "" {
		t.Fatal(review)
	}
	f.call(t, "PUT", path, `{"action":"rehire","confirmation":"stale"}`, 409, nil)
	f.call(t, "PUT", path, `{"action":"rehire","confirmation":"`+review.Confirmation+`"}`, 200, nil)
	f.call(t, "GET", path, "", 200, &state)
	if state.Departed || !state.ManualBlock {
		t.Fatal(state)
	}
	events, err := f.store.ManagementEvents(t.Context(), org.ID, m.ID, 0)
	if err != nil || len(events) == 0 || events[0].Action != "member.lifecycle.rehire" || events[0].Actor != f.memberID {
		t.Fatal(events, err)
	}
}

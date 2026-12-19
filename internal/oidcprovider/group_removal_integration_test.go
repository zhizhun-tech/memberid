//go:build integration

package oidcprovider

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestGroupRemovalPreview(t *testing.T) {
	f := newAccessFixture(t)
	org, member := f.member.OrganizationID, f.member.ID
	base := "/api/v1/organizations/" + org
	client := base + "/oidc-applications/" + exampleClientID
	group := func() string {
		t.Helper()
		id := f.manage("POST", base+"/groups", `{"displayName":"Editors"}`, 200)["id"].(string)
		f.manage("PUT", base+"/groups/"+id+"/members/"+member, `{"revision":1}`, 200)
		return id
	}
	left, right := group(), group()
	path := base + "/groups/" + left + "/members"
	request := fmt.Sprintf(`{"revision":2,"remove":[%q]}`, member)
	preview := func() identity.GroupRemovalPreview {
		t.Helper()
		raw, _ := json.Marshal(f.manage("POST", path+"/preview", request, 200))
		var v identity.GroupRemovalPreview
		if err := json.Unmarshal(raw, &v); err != nil || v.Review == "" {
			t.Fatal(err, string(raw))
		}
		return v
	}
	f.manage("POST", path+"/preview", fmt.Sprintf(`{"revision":1,"remove":[%q]}`, member), 409)
	f.manage("POST", path+"/preview", fmt.Sprintf(`{"revision":2,"remove":[%q]}`, f.otherMember.ID), 404)
	if v := preview(); len(v.Effects) != 0 {
		t.Fatal(v)
	}
	visible := client + "/group-visibility"
	activation := f.manage("GET", visible, "", 200)["activationId"]
	f.manage("PUT", visible, fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, activation, left), 200)
	if v := preview(); len(v.Effects) != 1 || v.Effects[0].Kind != "visibility" {
		t.Fatal(v)
	}
	sp := registerSAML(t, f.fixture, true)
	f.manage("PUT", base+"/saml-service-providers/"+sp.ID+"/member-admission", fmt.Sprintf(`{"revision":1,"mode":"selected","memberIds":[],"groupIds":[%q]}`, left), 200)
	f.manage("PUT", client+"/member-admission", fmt.Sprintf(`{"revision":1,"activationId":%q,"mode":"selected","memberIds":[],"groupIds":[%q,%q]}`, activation, left, right), 200)
	one := f.register(org, "https://reports.example.test")
	two := f.register(org, "https://catalog.example.test")
	for _, api := range []identity.APIResource{one, two} {
		f.decide(org, api.ID, bothAPIScopes, 200)
	}
	f.selectScope(org, one, "write", nil, []string{left})
	f.selectScope(org, two, "write", []string{member}, []string{left})
	v := preview()
	if len(v.Effects) != 5 {
		t.Fatal(v)
	}
	for _, e := range v.Effects {
		if e.MemberID != member {
			t.Fatal(e)
		}
		switch e.Kind {
		case "admission":
			if e.Application.ID == sp.ID {
				if e.Application.Protocol != "saml" || len(e.Remaining) != 0 || e.Direct {
					t.Fatal(e)
				}
			} else if len(e.Remaining) != 1 || e.Remaining[0].ID != right {
				t.Fatal(e)
			}
		case "scope":
			if e.Scope != "write" || e.Direct != (e.ResourceID == two.ID) || len(e.Remaining) != 0 {
				t.Fatal(e)
			}
		}
	}
	if next := preview(); next.Review != v.Review {
		t.Fatal("preview mutated state")
	}
	if detail := f.manage("GET", base+"/groups/"+left, "", 200); detail["revision"] != float64(2) || detail["memberCount"] != float64(1) {
		t.Fatal(detail)
	}
	// Change the surviving path without touching the group or the effect count.
	f.selectScope(org, one, "write", nil, []string{left, right})
	next := preview()
	if next.Review == v.Review || len(next.Effects) != len(v.Effects) {
		t.Fatal(next)
	}
	remove := func(review string, status int) {
		t.Helper()
		f.manage("DELETE", path+"/"+member, fmt.Sprintf(`{"revision":2,"removalReview":%q}`, review), status)
	}
	remove(v.Review, 409)
	f.manage("PATCH", path, fmt.Sprintf(`{"revision":2,"remove":[%q],"removalReview":%q}`, member, v.Review), 409)
	if again := preview(); again.Review != next.Review {
		t.Fatal("failed review changed the roster")
	}
	if err := identity.CheckSAMLAdmission(t.Context(), f.store.Database(), org, sp.ID, member, math.MaxInt64); err != nil {
		t.Fatal(err)
	}
	scopes := one.ScopeToken("read") + " " + one.ScopeToken("write")
	token, refresh := f.selectToken(apiCodeForm(f.apiCode(f.member, scopes, one.ResourceURI)), one.ResourceURI, "", scopes)
	verifier := f.verifierFor(one, org)
	remove(next.Review, 200)
	if err := identity.CheckSAMLAdmission(t.Context(), f.store.Database(), org, sp.ID, member, math.MaxInt64); !errors.Is(err, identity.ErrIneligible) {
		t.Fatal("SAML admission mismatch", err)
	}
	if got, err := f.store.VisibleGroupIDs(t.Context(), org, exampleClientID, member); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	if f.introspect(verifier, token, 200, false)["active"] != true {
		t.Fatal("remaining group did not preserve the token")
	}
	f.selectToken(refresh, one.ResourceURI, "", scopes)
	direct := two.ScopeToken("read") + " " + two.ScopeToken("write")
	f.selectToken(apiCodeForm(f.apiCode(f.member, direct, two.ResourceURI)), two.ResourceURI, "", direct)
}

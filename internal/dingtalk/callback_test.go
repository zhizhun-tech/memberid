package dingtalk

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestApplicationCallback(t *testing.T) {
	c := Callback{Token: rand.Text(), EncryptionKey: strings.Repeat(rand.Text(), 2)[:43]}
	const app = "application"
	parse := func(b []byte) url.Values {
		t.Helper()
		var fields map[string]string
		if json.Unmarshal(b, &fields) != nil || len(fields) != 4 {
			t.Fatal("invalid reply")
		}
		return url.Values{"signature": {fields["msg_signature"]}, "timestamp": {fields["timeStamp"]}, "nonce": {fields["nonce"]}}
	}
	reply, err := c.Acknowledge(app)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := c.open(parse(reply), reply, app)
	if err != nil || string(plain) != "success" {
		t.Fatal("acknowledgement", err)
	}
	for _, test := range []struct {
		name, message   string
		valid, employee bool
	}{
		{"url", `{"EventType":"check_url"}`, true, false},
		{"other", `{"EventType":"chat_update","CorpId":"tenant"}`, true, false},
		{"leave", `{"EventType":"user_leave_org","CorpId":"tenant","EventTime":123456,"timeStamp":"123","eventId":"event","userId":["employee"]}`, true, true},
		{"addition", `{"EventType":"user_add_org","CorpId":"tenant","EventTime":123456,"eventId":"event","UserId":["employee"]}`, true, true},
		{"change", `{"EventType":"user_modify_org","CorpId":"tenant","EventTime":123456,"eventId":"event","UserId":["employee"]}`, true, true},
		{"wrong corporation", `{"EventType":"user_leave_org","CorpId":"other","EventTime":123456,"eventId":"event","userId":["employee"]}`, false, false},
		{"missing event time", `{"EventType":"user_leave_org","CorpId":"tenant","timeStamp":"123","eventId":"event","UserId":["employee"]}`, false, false},
		{"missing event ID", `{"EventType":"user_leave_org","CorpId":"tenant","EventTime":123456,"BizId":"id","userId":["employee"]}`, false, false},
		{"empty", `{}`, false, false},
	} {
		wire, err := c.seal(app, test.message)
		if err != nil {
			t.Fatal(err)
		}
		q := parse(wire)
		check := func(form string) {
			t.Helper()
			event, err := c.Receive(q, wire, app, "tenant")
			if (err == nil) != test.valid || (event != nil) != test.employee || event != nil && (event.BornTime != 123456 || event.ID != "event" || len(event.UserIDs) != 1 || event.UserIDs[0] != "employee") {
				t.Fatal(test.name, form, err)
			}
			if _, err := c.Receive(q, wire, "different", "tenant"); err == nil {
				t.Fatal("wrong owner", form)
			}
		}
		check("signature")
		q.Set("msg_signature", q.Get("signature"))
		check("both")
		q.Del("signature")
		check("msg_signature")
		q.Set("nonce", "different")
		if _, err := c.Receive(q, wire, app, "tenant"); err == nil {
			t.Fatal("wrong signature")
		}
	}
	wire, err := c.seal(app, `{"EventType":"check_url"}`)
	if err != nil {
		t.Fatal(err)
	}
	q := parse(wire)
	sig := q.Get("signature")
	for _, test := range []struct {
		name                    string
		signature, msgSignature []string
	}{
		{"missing", nil, nil},
		{"matching but invalid", []string{"wrong"}, []string{"wrong"}},
		{"conflicting alias", []string{sig}, []string{"different"}},
		{"conflicting signature", []string{"different"}, []string{sig}},
		{"repeated signature", []string{sig, sig}, nil},
		{"repeated msg_signature", nil, []string{sig, sig}},
		{"repeated with alias", []string{sig}, []string{sig, sig}},
	} {
		q["signature"], q["msg_signature"] = test.signature, test.msgSignature
		if _, err := c.Receive(q, wire, app, "tenant"); err == nil {
			t.Fatal(test.name)
		}
	}
	for _, raw := range []string{"bad", base64.StdEncoding.EncodeToString(make([]byte, 16)), base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		wire, _ := json.Marshal(map[string]string{"encrypt": raw})
		q := url.Values{"msg_signature": {c.signature("123", "nonce", raw)}, "timestamp": {"123"}, "nonce": {"nonce"}}
		if _, err := c.Receive(q, wire, app, "tenant"); err == nil {
			t.Fatal("invalid ciphertext")
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", 42), strings.Repeat("b", 42) + "\n"} {
		if (Callback{Token: c.Token, EncryptionKey: bad}).Valid() {
			t.Fatal("invalid key")
		}
	}
}

func TestCallbackFailureReasons(t *testing.T) {
	c := Callback{Token: rand.Text(), EncryptionKey: strings.Repeat(rand.Text(), 2)[:43]}
	for _, test := range []struct{ event, want string }{
		{`{"EventType":"user_modify_org","CorpId":"private-other"}`, "corporation"},
		{`{"EventType":"user_modify_org","CorpId":"tenant","userId":["private-user"]}`, "invalid_EventTime_eventId"},
		{`{"EventType":"user_modify_org","CorpId":"tenant","EventTime":"private-time"}`, "type_EventTime"},
		{`{"EventType":"user_modify_org","userId":"private-user"}`, "type_userId"},
		{`{"private-field":`, "event_json"},
	} {
		wire, err := c.seal("app", test.event)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]string
		if err := json.Unmarshal(wire, &fields); err != nil {
			t.Fatal(err)
		}
		q := url.Values{"signature": {fields["msg_signature"]}, "timestamp": {fields["timeStamp"]}, "nonce": {fields["nonce"]}}
		_, err = c.Receive(q, wire, "app", "tenant")
		if got := CallbackFailureReason(err); got != test.want || strings.Contains(err.Error(), "private") {
			t.Fatalf("got %q, want %q", got, test.want)
		}
	}
}

func TestCallbackUsesEventBodyTime(t *testing.T) {
	c := Callback{Token: rand.Text(), EncryptionKey: strings.Repeat(rand.Text(), 2)[:43]}
	for _, test := range []struct {
		fields string
		want   int64
	}{
		{`"timeStamp":"1685501863357"`, 1685501863357},
		{`"EventTime":0,"timeStamp":1685501863357`, 1685501863357},
		{`"EventTime":1663143335567,"timeStamp":"1685501863357"`, 1663143335567},
		{`"EventTime":1663143335567,"timeStamp":{}`, 1663143335567},
		{`"EventTime":-1,"timeStamp":"1685501863357"`, 0},
		{`"timeStamp":"1685501863"`, 0},
		{`"timeStamp":"168550186335x"`, 0},
		{`"timeStamp":null`, 0},
		{`"timeStamp":1685501863357.5`, 0},
		{`"BizId":"1685501863357"`, 0},
	} {
		payload := `{"EventType":"user_modify_org","CorpId":"tenant","eventId":"change","userId":["employee"],` + test.fields + "}"
		wire, err := c.seal("app", payload)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]string
		if err := json.Unmarshal(wire, &fields); err != nil {
			t.Fatal(err)
		}
		q := url.Values{"signature": {fields["msg_signature"]}, "timestamp": {fields["timeStamp"]}, "nonce": {fields["nonce"]}}
		event, err := c.Receive(q, wire, "app", "tenant")
		if test.want == 0 {
			if err == nil || event != nil {
				t.Fatal("accepted invalid event timestamp", test.fields)
			}
		} else if err != nil || event == nil || event.BornTime != test.want {
			t.Fatal("wrong event timestamp", test.fields, CallbackFailureReason(err))
		}
	}
}

package dingtalk

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Subject includes the prior employee identity only when checking a verified binding.
// A fresh sign-in or provisioning request has only a UnionID.
type Subject struct {
	UnionID     string
	UserID      string
	ConfirmedAt time.Time
}

var ErrMembershipUnknown = errors.New("DingTalk membership unresolved")

// Discard all other fields, including phone numbers, at the transport boundary.
type departurePage struct {
	Records []struct {
		UserID    string    `json:"userId"`
		LeaveTime time.Time `json:"leaveTime"`
	} `json:"records"`
	NextToken string `json:"nextToken"`
}

func (client *Client) departures(ctx context.Context, token string, start, end time.Time, cursor string, size int) (departurePage, error) {
	params := url.Values{
		"startTime": {start.Format(time.RFC3339)}, "endTime": {end.Format(time.RFC3339)},
		"nextToken": {cursor}, "maxResults": {strconv.Itoa(size)},
	}
	var page departurePage
	info, err := client.request(ctx, http.MethodGet, "https://api.dingtalk.com/v1.0/contact/empLeaveRecords?"+params.Encode(), nil, token, false, &page)
	if err == nil && (page.Records == nil || len(page.Records) > size) {
		err = ErrUnavailable
	}
	if err != nil {
		return departurePage{}, info.failure(DepartureRecords, err)
	}
	return page, nil
}

// A return does not erase the earlier leave record. Search newest windows
// first under the original lookup deadline and per-source request budget.
func (client *Client) checkDeparture(ctx context.Context, token string, subject Subject) error {
	since := subject.ConfirmedAt.UTC().Truncate(time.Second)
	end := time.Now().UTC().Truncate(time.Second)
	for end.After(since) {
		start := end.Add(-365 * 24 * time.Hour)
		if start.Before(since) {
			start = since
		}
		seen := make(map[string]bool)
		for cursor := "0"; cursor != ""; {
			if seen[cursor] {
				return ErrUnavailable
			}
			seen[cursor] = true
			page, err := client.departures(ctx, token, start, end, cursor, 50)
			if err != nil {
				return err
			}
			for _, record := range page.Records {
				if record.UserID == subject.UserID && record.LeaveTime.After(subject.ConfirmedAt) &&
					!record.LeaveTime.Before(start) && !record.LeaveTime.After(end) {
					return ErrNotMember
				}
			}
			cursor = page.NextToken
		}
		end = start
	}
	return ErrMembershipUnknown
}

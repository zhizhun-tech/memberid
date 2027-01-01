package dingtalk

import (
	"context"
	"errors"
	"time"
)

type Observation struct {
	Status    string    `json:"status"`
	CheckedAt time.Time `json:"checkedAt,omitzero"`
}

type DirectoryCheck struct {
	ApplicationToken Observation `json:"applicationToken"`
	EmployeeSearch   Observation `json:"employeeSearch"`
	EmployeeDetail   Observation `json:"employeeDetail"`
	DepartureRecords Observation `json:"departureRecords"`
	Match            string      `json:"match,omitempty"`
}

func observe(err, denial error) Observation {
	status := "verified"
	if errors.Is(err, denial) {
		status = "denied"
	} else if err != nil {
		status = "inconclusive"
	}
	return Observation{status, time.Now().UTC()}
}

// CheckDirectory probes departure access independently of the employee match.
// Only a single unambiguous match permits reading a detail record.
func (client *Client) CheckDirectory(ctx context.Context, corp, app, secret, query string) (DirectoryCheck, error) {
	unchecked := Observation{Status: "unchecked"}
	result := DirectoryCheck{ApplicationToken: unchecked, EmployeeSearch: unchecked, EmployeeDetail: unchecked, DepartureRecords: unchecked}
	if !validValue(query, 128) {
		return result, ErrUnavailable
	}
	token, info, err := client.applicationToken(ctx, corp, app, secret)
	result.ApplicationToken = observe(err, ErrAuthorizationDenied)
	if err != nil {
		return result, info.failure(ApplicationToken, err)
	}
	end := time.Now().UTC().Truncate(time.Second)
	_, historyErr := client.departures(ctx, token, end.Add(-time.Minute), end, "0", 1)
	result.DepartureRecords = observe(historyErr, ErrDirectoryPermission)
	if errors.Is(historyErr, ErrRateLimited) {
		return result, historyErr
	}
	ids, more, err := client.searchEmployeeIDs(ctx, token, query, 0, 1)
	result.EmployeeSearch = observe(err, ErrDirectoryPermission)
	if err != nil {
		return result, err
	}
	switch {
	case len(ids) == 0:
		result.Match = "none"
	case more:
		result.Match = "multiple"
	default:
		result.Match = "single"
		_, err = client.employeeDetail(ctx, token, ids[0])
		result.EmployeeDetail = observe(err, ErrDirectoryPermission)
	}
	if err != nil {
		return result, err
	}
	return result, historyErr
}

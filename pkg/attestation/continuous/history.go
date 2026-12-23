package continuous

import (
	"context"
	"errors"
	"slices"
	"strconv"
)

// ListVerdictsRequest asks for one page of a device's verdicts, newest first.
type ListVerdictsRequest struct {
	// DeviceID names the device within the caller's tenant.
	DeviceID string `json:"device_id"`

	// Cursor continues a listing: the NextCursor of the page before. Empty
	// starts at the device's newest verdict.
	Cursor string `json:"cursor,omitempty"`

	// Limit is the page size. Zero means DefaultVerdictPageSize; a limit
	// above MaxVerdictPageSize is capped to it.
	Limit int `json:"limit,omitempty"`
}

// ListVerdictsResponse is one page of a device's verdicts, newest first. A
// device the tenant has no verdict for, whether it exists elsewhere or not,
// reads as one empty page.
type ListVerdictsResponse struct {
	Verdicts []Verdict `json:"verdicts"`

	// NextCursor asks for the page after this one; empty on the last page.
	// It is opaque to the caller.
	NextCursor string `json:"next_cursor,omitempty"`
}

// ErrNilRequest reports a verdict listing asked for without a request.
var ErrNilRequest = errors.New("continuous: request is nil")

// ListVerdictsNewestFirst returns the page of tenant's device's verdicts req
// asks for. The order is the reverse of the save order, the one order later
// saves never change: a cursor names a place in the stored history rather
// than a distance from its end, so a verdict saved between two pages neither
// repeats nor hides an older one. It belongs to a listing started afterwards.
//
// A nil request is ErrNilRequest; an unusable tenant, device ID, cursor or
// limit is an *InputError.
func (s *Store) ListVerdictsNewestFirst(ctx context.Context, tenant string, req *ListVerdictsRequest) (*ListVerdictsResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.Limit < 0 {
		return nil, &InputError{Field: "limit", Cause: errors.New("is negative")}
	}
	limit := uint64(min(req.Limit, MaxVerdictPageSize))
	if limit == 0 {
		limit = DefaultVerdictPageSize
	}
	before, err := parseVerdictCursor(req.Cursor)
	if err != nil {
		return nil, err
	}
	prefix, err := devicePrefix(tenant, req.DeviceID)
	if err != nil {
		return nil, err
	}
	page := &ListVerdictsResponse{Verdicts: []Verdict{}}
	head, found, err := s.readHead(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if !found {
		return page, nil
	}
	// Only a page that starts past the head looks there, for records whose
	// head update failed; a later page reads its own records only.
	last := before - 1
	var folded []Verdict
	if before == 0 || last > head.Count {
		next, extra, err := s.fold(ctx, prefix, head, 0, nil)
		if err != nil {
			return nil, err
		}
		folded = extra
		if before == 0 || last > next.Count {
			last = next.Count
		}
	}
	if last == 0 {
		return page, nil
	}
	first := uint64(1)
	if last > limit {
		first = last - limit + 1
	}
	if first <= head.Count {
		if page.Verdicts, err = s.readRange(ctx, prefix, first, min(last, head.Count)); err != nil {
			return nil, err
		}
	}
	if last > head.Count {
		from := max(first, head.Count+1) - head.Count - 1
		page.Verdicts = append(page.Verdicts, folded[from:last-head.Count]...)
	}
	slices.Reverse(page.Verdicts)
	if first > 1 {
		page.NextCursor = strconv.FormatUint(first, 10)
	}
	return page, nil
}

// parseVerdictCursor returns the sequence a page ends before, or zero for the
// empty cursor, which starts at the newest verdict.
func parseVerdictCursor(cursor string) (uint64, error) {
	if cursor == "" {
		return 0, nil
	}
	before, err := strconv.ParseUint(cursor, 10, 64)
	if err != nil || before == 0 {
		return 0, &InputError{Field: "cursor", Cause: errors.New("was not issued by a verdict listing")}
	}
	return before, nil
}

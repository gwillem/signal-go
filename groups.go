package signal

import (
	"context"
	"errors"

	"github.com/gwillem/signal-go/internal/signalservice"
)

type GroupUpdate = signalservice.GroupUpdate
type GroupResult = signalservice.GroupResult

// UpdateGroup creates a group for an empty id, or changes the group with that hex id.
func (c *Client) UpdateGroup(ctx context.Context, id string, u GroupUpdate) (GroupResult, error) {
	if c.service == nil {
		return GroupResult{}, errors.New("client: not loaded")
	}
	return c.service.UpdateGroup(ctx, id, u)
}

// JoinGroup joins the linked group or requests approval from its admins.
func (c *Client) JoinGroup(ctx context.Context, link string) (GroupResult, error) {
	if c.service == nil {
		return GroupResult{}, errors.New("client: not loaded")
	}
	return c.service.JoinGroup(ctx, link)
}

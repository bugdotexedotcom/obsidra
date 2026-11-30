package server

import (
	"context"
	"errors"
	"testing"
	"time"

	actool "obsidra-sdk/tool"
)

type fakeMCPClient struct{ id int }

func (fakeMCPClient) Tools(context.Context) ([]actool.CoreTool, error) { return nil, nil }
func (fakeMCPClient) Close() error                                     { return nil }

func TestRetryMCPConnectRetriesTransientFailures(t *testing.T) {
	calls := 0
	cl, err := retryMCPConnect(context.Background(), 3, time.Millisecond, func() (mcpClient, error) {
		calls++
		if calls < 3 {
			return nil, errors.New("connection refused")
		}
		return &fakeMCPClient{id: 1}, nil
	})
	if err != nil || cl == nil || calls != 3 {
		t.Fatalf("want success on third attempt, calls=%d err=%v", calls, err)
	}
}

func TestRetryMCPConnectStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	_, err := retryMCPConnect(ctx, 3, time.Second, func() (mcpClient, error) {
		calls++
		return nil, errors.New("down")
	})
	if err == nil || calls != 1 {
		t.Fatalf("want one call then context error, calls=%d err=%v", calls, err)
	}
}

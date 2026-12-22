package pubsub

import (
	"errors"
	"testing"

	"go.uber.org/mock/gomock"

	"github.com/llnl/wormhole-holepunch/internal/ctls/logs"
	"github.com/llnl/wormhole-holepunch/test/mocks/mock_logs"
)

func Test_logPubSubError(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	ll := mock_logs.NewMockLogger(ctrl)
	ctx := t.Context()

	ll.EXPECT().StringArg("error", "publish unavailable").
		Return(logs.InitializeDiscard().StringArg("error", "publish unavailable"))
	ll.EXPECT().WarnCtx(ctx, "PubSub Publish failed", gomock.Any())

	logPubSubError(ctx, ll, "Publish", errors.New("publish unavailable"))
}

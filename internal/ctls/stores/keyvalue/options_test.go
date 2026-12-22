package keyvalue

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func Test_ResolveOptions(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		got := ResolveOptions()

		assert.Zero(t, got.TTL)
		assert.Zero(t, got.Revision)
		assert.False(t, got.RevisionSet)
		assert.Nil(t, got.RevisionOut)
	})

	t.Run("applies all options", func(t *testing.T) {
		var revisionOut uint64
		got := ResolveOptions(
			WithTTL(time.Minute),
			WithRevision(42),
			WithRevisionOut(&revisionOut),
		)

		assert.Equal(t, time.Minute, got.TTL)
		assert.Equal(t, uint64(42), got.Revision)
		assert.True(t, got.RevisionSet)
		assert.Same(t, &revisionOut, got.RevisionOut)
	})
}

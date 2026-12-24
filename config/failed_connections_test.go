package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFailedConnections(t *testing.T) {
	parse := func(section string) (*FailedConnections, error) {
		raw, err := UnmarshalRawConfig([]byte("mode: direct\n" + section))
		require.NoError(t, err)
		return parseFailedConnections(raw.Failed)
	}
	for section, want := range map[string]FailedConnections{
		"":                                   {},
		"failed-connections: {size: 5}":      {},
		"failed-connections: {enable: true}": {Size: 200, MaxAge: 10 * time.Minute},
		"failed-connections: {enable: true, size: 5, max-age: 60}": {Size: 5, MaxAge: time.Minute},
	} {
		got, err := parse(section)
		require.NoError(t, err, section)
		assert.Equal(t, want, *got, section)
	}
	for _, bad := range []string{"size: -1", "size: 1001", "max-age: -1", "max-age: 86401"} {
		_, err := parse("failed-connections: {enable: true, " + bad + "}")
		assert.Error(t, err, bad)
	}
}

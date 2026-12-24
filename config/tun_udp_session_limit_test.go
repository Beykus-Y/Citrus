package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTunUDPSessionLimit(t *testing.T) {
	for _, tt := range []struct {
		name, yaml string
		want       int
		wantErr    bool
	}{
		{name: "no key", yaml: "tun: {enable: false}\n"},
		{name: "zero is the default", yaml: "tun: {udp-session-limit: 0}\n"},
		{name: "a limit", yaml: "tun: {udp-session-limit: 512}\n", want: 512},
		{name: "negative", yaml: "tun: {udp-session-limit: -1}\n", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := UnmarshalRawConfig([]byte(tt.yaml))
			require.NoError(t, err)
			general := &General{}
			err = parseTun(raw.Tun, &DNS{}, general)
			if tt.wantErr {
				require.ErrorContains(t, err, "udp-session-limit")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, general.Tun.UDPSessionLimit)
		})
	}
}

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseGeneralClientFingerprintPolicy(t *testing.T) {
	for yaml, want := range map[string]string{
		"mode: rule":                               "modern",
		"client-fingerprint-policy: modern":        "modern",
		"client-fingerprint-policy: compatibility": "compatibility",
	} {
		raw, err := UnmarshalRawConfig([]byte(yaml))
		require.NoError(t, err)
		general, err := parseGeneral(raw)
		require.NoError(t, err)
		require.Equal(t, want, general.ClientFingerprintPolicy, yaml)
	}
	raw, err := UnmarshalRawConfig([]byte("client-fingerprint-policy: legacy"))
	require.NoError(t, err)
	_, err = parseGeneral(raw)
	require.ErrorContains(t, err, "client-fingerprint-policy")
}

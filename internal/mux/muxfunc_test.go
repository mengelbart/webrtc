// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package mux

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMatchQUIC(t *testing.T) {
	require.False(t, MatchQUIC(nil))

	for i := 0; i <= 255; i++ {
		buf := []byte{byte(i), 0, 0, 0}
		isQUIC := (i >= 64 && i <= 127) || i >= 192
		require.Equal(t, isQUIC, MatchQUIC(buf), "first byte %d", i)

		// Matchers used on the same Mux must be disjoint.
		if isQUIC {
			require.False(t, MatchDTLS(buf), "first byte %d", i)
			require.False(t, MatchSRTPOrSRTCP(buf), "first byte %d", i)
		}
	}
}

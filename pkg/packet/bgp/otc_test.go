package bgp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathAttributeOTC(t *testing.T) {
	for _, wire := range [][]byte{
		{0xc0, 35, 4, 0, 1, 0, 15},
		{0xc1, 35, 4, 0, 1, 0, 15}, // Reserved flag bit.
		{0xe0, 35, 4, 0, 1, 0, 15},
		{0xf0, 35, 0, 4, 0, 1, 0, 15},
	} {
		attr, err := GetPathAttribute(wire)
		require.NoError(t, err)
		require.IsType(t, &PathAttributeOTC{}, attr)
		require.NoError(t, attr.DecodeFromBytes(wire))
		assert.Equal(t, uint32(65551), attr.(*PathAttributeOTC).AS)
		got, err := attr.Serialize()
		require.NoError(t, err)
		assert.Equal(t, wire, got)
	}
}

func TestMalformedOTCTreatAsWithdraw(t *testing.T) {
	for _, otc := range [][]byte{
		{0xc0, 35, 0},
		{0xc0, 35, 3, 0, 1, 2},
		{0xc0, 35, 5, 0, 1, 2, 3, 4},
		{0xc0, 35, 5, 0, 1, 2, 3}, // Length extends into the NLRI.
		{0xd0, 35, 0xff, 0xff},    // Length plus header exceeds 65535.
		{0x80, 35, 4, 0, 1, 2, 3},
		{0x40, 35, 4, 0, 1, 2, 3},
	} {
		attrs := []byte{
			0x40, 1, 1, 0, // ORIGIN
			0x40, 2, 0, // AS_PATH
			0x40, 3, 4, 192, 0, 2, 1, // NEXT_HOP
		}
		attrs = append(attrs, otc...)
		wire := append([]byte{0, 0, 0, byte(len(attrs))}, attrs...)
		wire = append(wire, 24, 198, 51, 100) // 198.51.100.0/24

		var update BGPUpdate
		err := update.DecodeFromBytes(wire)
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr, "OTC %x", otc)
		assert.Equal(t, ERROR_HANDLING_TREAT_AS_WITHDRAW, msgErr.ErrorHandling)
		require.Len(t, update.NLRI, 1)
		assert.Equal(t, "198.51.100.0/24", update.NLRI[0].NLRI.String())
	}
}

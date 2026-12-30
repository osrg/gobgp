package bgp

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathAttributeOTCDecodeFromUnknown(t *testing.T) {
	// The speaker uses PathAttrFlags to decide whether to set Partial.
	assert.NotContains(t, PathAttrFlags, BGP_ATTR_TYPE_OTC)
	for _, wire := range [][]byte{
		{0xc0, 35, 4, 0, 1, 0, 15},
		{0xe0, 35, 4, 0, 1, 0, 15},
		{0xf0, 35, 0, 4, 0, 1, 0, 15},
	} {
		raw := bytes.Clone(wire)
		attr, err := GetPathAttribute(raw)
		require.NoError(t, err)
		require.IsType(t, &PathAttributeUnknown{}, attr)
		require.NoError(t, attr.DecodeFromBytes(raw))

		var decoded PathAttributeOTC
		require.NoError(t, decoded.DecodeFromUnknown(attr.(*PathAttributeUnknown)))
		assert.Equal(t, uint32(65551), decoded.AS)
		assert.Equal(t, wire, raw)

		var otc PathAttributeOTC
		require.NoError(t, otc.DecodeFromBytes(raw))
		assert.Equal(t, decoded, otc)
		clear(raw)
		got, err := decoded.Serialize()
		require.NoError(t, err)
		assert.Equal(t, wire, got)
	}
}

func TestPathAttributeOTCRejectsInvalidInput(t *testing.T) {
	const flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE
	unknown := NewPathAttributeUnknown(flags, 255, []byte{1, 2, 3, 4})
	var otc PathAttributeOTC
	require.Error(t, otc.DecodeFromUnknown(nil))
	require.Error(t, otc.DecodeFromUnknown(unknown))

	for _, wire := range [][]byte{
		{0xc0, 35, 3, 0, 1, 2},
		{0xc0, 35, 5, 0, 1, 2, 3, 4},
		{0x80, 35, 4, 0, 1, 2, 3},
		{0x40, 35, 4, 0, 1, 2, 3},
	} {
		var attr PathAttributeUnknown
		require.NoError(t, attr.DecodeFromBytes(wire))
		err := otc.DecodeFromUnknown(&attr)
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Equal(t, ERROR_HANDLING_TREAT_AS_WITHDRAW, msgErr.ErrorHandling)
		original, err := attr.Serialize()
		require.NoError(t, err)
		assert.Equal(t, wire, original)
	}
}

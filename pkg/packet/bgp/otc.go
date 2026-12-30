package bgp

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// PathAttributeOTC is the Only to Customer attribute (RFC 9234 Section 5).
// UPDATE decoding leaves OTC as a PathAttributeUnknown so that a speaker
// without BGP Role support continues to propagate it as an unknown attribute.
type PathAttributeOTC struct {
	PathAttribute
	AS uint32
}

// DecodeFromUnknown reads an OTC attribute for inspection. It leaves attr
// unchanged for propagation and conversion to the gRPC API.
func (p *PathAttributeOTC) DecodeFromUnknown(attr *PathAttributeUnknown) error {
	if attr == nil || attr.Type != BGP_ATTR_TYPE_OTC {
		return malformedAttrListErr("expected an OTC attribute")
	}
	const flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANSITIVE
	if attr.Flags&flags != flags {
		return NewMessageErrorWithErrorHandling(BGP_ERROR_UPDATE_MESSAGE_ERROR,
			BGP_ERROR_SUB_ATTRIBUTE_FLAGS_ERROR, nil, ERROR_HANDLING_TREAT_AS_WITHDRAW, nil, "invalid OTC flags")
	}
	if attr.Length != 4 || len(attr.Value) != 4 {
		return NewMessageErrorWithErrorHandling(BGP_ERROR_UPDATE_MESSAGE_ERROR,
			BGP_ERROR_SUB_ATTRIBUTE_LENGTH_ERROR, nil, ERROR_HANDLING_TREAT_AS_WITHDRAW, nil, "invalid OTC length")
	}
	p.PathAttribute = attr.PathAttribute
	p.AS = binary.BigEndian.Uint32(attr.Value)
	return nil
}

func (p *PathAttributeOTC) DecodeFromBytes(data []byte, options ...*MarshallingOption) error {
	var attr PathAttributeUnknown
	if err := attr.DecodeFromBytes(data, options...); err != nil {
		return err
	}
	return p.DecodeFromUnknown(&attr)
}

func (p *PathAttributeOTC) Serialize(options ...*MarshallingOption) ([]byte, error) {
	var value [4]byte
	binary.BigEndian.PutUint32(value[:], p.AS)
	return p.PathAttribute.Serialize(value[:], options...)
}

func (p *PathAttributeOTC) String() string {
	return fmt.Sprintf("{OTC: %d}", p.AS)
}

func (p *PathAttributeOTC) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type BGPAttrType `json:"type"`
		AS   uint32      `json:"as"`
	}{p.Type, p.AS})
}

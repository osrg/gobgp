package bgp

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// PathAttributeOTC is the Only to Customer attribute (RFC 9234 Section 5).
type PathAttributeOTC struct {
	PathAttribute
	AS uint32
}

func (p *PathAttributeOTC) DecodeFromBytes(data []byte, options ...*MarshallingOption) error {
	value, err := p.PathAttribute.DecodeFromBytes(data, options...)
	if err != nil {
		return err
	}
	if p.Length != 4 {
		return NewMessageError(BGP_ERROR_UPDATE_MESSAGE_ERROR, BGP_ERROR_SUB_ATTRIBUTE_LENGTH_ERROR, nil, "invalid OTC length")
	}
	p.AS = binary.BigEndian.Uint32(value)
	return nil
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

func NewPathAttributeOTC(as uint32) *PathAttributeOTC {
	t := BGP_ATTR_TYPE_OTC
	return &PathAttributeOTC{
		PathAttribute: PathAttribute{
			Flags:  PathAttrFlags[t],
			Type:   t,
			Length: 4,
		},
		AS: as,
	}
}

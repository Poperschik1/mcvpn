package protocol

import (
	"encoding/binary"
	"net"
)

const (
	MagicHeader  = 0x4D435650 // "MCVP"
	Version      = 1
	MaxUDPPacket = 1400
)

const (
	MsgHandshake = iota
	MsgHandshakeAck
	MsgData
	MsgPing
	MsgPong
)

type Packet struct {
	Header  uint32
	Version uint8
	Type    uint8
	Length  uint16
	Payload []byte
}

func BuildHandshake() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf, MagicHeader)
	buf[4] = Version
	buf[5] = MsgHandshake
	binary.BigEndian.PutUint16(buf[6:], 0)
	return buf
}

func BuildHandshakeAck() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf, MagicHeader)
	buf[4] = Version
	buf[5] = MsgHandshakeAck
	binary.BigEndian.PutUint16(buf[6:], 0)
	return buf
}

func BuildDataPacket(data []byte) []byte {
	buf := make([]byte, 8+len(data))
	binary.BigEndian.PutUint32(buf, MagicHeader)
	buf[4] = Version
	buf[5] = MsgData
	binary.BigEndian.PutUint16(buf[6:], uint16(len(data)))
	copy(buf[8:], data)
	return buf
}

func BuildPing() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf, MagicHeader)
	buf[4] = Version
	buf[5] = MsgPing
	binary.BigEndian.PutUint16(buf[6:], 0)
	return buf
}

func BuildPong() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf, MagicHeader)
	buf[4] = Version
	buf[5] = MsgPong
	binary.BigEndian.PutUint16(buf[6:], 0)
	return buf
}

func ParsePacket(data []byte) (*Packet, error) {
	if len(data) < 8 {
		return nil, ErrInvalidPacket
	}

	header := binary.BigEndian.Uint32(data)
	if header != MagicHeader {
		return nil, ErrInvalidPacket
	}

	pkt := &Packet{
		Header:  header,
		Version: data[4],
		Type:    data[5],
		Length:  binary.BigEndian.Uint16(data[6:8]),
	}

	if len(data) >= 8 {
		pkt.Payload = data[8:]
	}

	return pkt, nil
}

func SendPacket(conn *net.UDPConn, addr *net.UDPAddr, data []byte) error {
	_, err := conn.WriteToUDP(data, addr)
	return err
}

var ErrInvalidPacket = &ProtocolError{"invalid packet"}

type ProtocolError struct {
	Msg string
}

func (e *ProtocolError) Error() string {
	return "protocol: " + e.Msg
}

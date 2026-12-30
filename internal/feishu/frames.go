package feishu

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"time"
)

// Feishu's pbbp2 Frame uses protobuf varints and byte strings. Preserve
// correlation fields verbatim when replacing the payload in a response.
type frame struct {
	method            uint64
	headers           map[string]string
	metadata, payload []byte
}

func readField(data []byte) (tag, value uint64, field, rest []byte, err error) {
	tag, n := binary.Uvarint(data)
	if n <= 0 || tag < 8 {
		return 0, 0, nil, nil, ErrEvent
	}
	data = data[n:]
	value, n = binary.Uvarint(data)
	if n <= 0 {
		return 0, 0, nil, nil, ErrEvent
	}
	data = data[n:]
	switch tag & 7 {
	case 0:
		return tag, value, nil, data, nil
	case 2:
		if value <= uint64(len(data)) {
			return tag, value, data[:value], data[value:], nil
		}
	}
	return 0, 0, nil, nil, ErrEvent
}

func parseFrame(data []byte) (frame, error) {
	f := frame{headers: make(map[string]string)}
	var required int
	for len(data) > 0 {
		tag, value, field, rest, err := readField(data)
		if err != nil {
			return frame{}, err
		}
		switch tag {
		case 8, 16, 24, 32:
			required |= 1 << (tag/8 - 1)
			if tag == 32 {
				f.method = value
			}
		case 42:
			k, _, key, more, err := readField(field)
			if err != nil || k != 10 || len(f.headers) >= 128 {
				return frame{}, ErrEvent
			}
			v, _, val, end, err := readField(more)
			if err != nil || v != 18 || len(end) != 0 {
				return frame{}, ErrEvent
			}
			f.headers[string(key)] = string(val)
		case 66:
			f.payload = field
		}
		if tag != 66 {
			f.metadata = append(f.metadata, data[:len(data)-len(rest)]...)
		}
		data = rest
	}
	if required != 15 || f.method > 1 {
		return frame{}, ErrEvent
	}
	return f, nil
}

func appendField(dst []byte, tag byte, value []byte) []byte {
	dst = binary.AppendUvarint(append(dst, tag), uint64(len(value)))
	return append(dst, value...)
}

func appendHeader(dst []byte, key, value string) []byte {
	h := appendField(nil, 10, []byte(key))
	return appendField(dst, 42, appendField(h, 18, []byte(value)))
}

func pingFrame(service uint64) []byte {
	meta := binary.AppendUvarint([]byte{8, 0, 16, 0, 24}, service)
	return appendHeader(append(meta, 32, 0), "type", "ping")
}

const maxMessage = 1 << 20

type fragments struct {
	parts           [][]byte
	start           time.Time
	received, total int
}

type messages map[string]*fragments

func (m messages) assemble(f frame, now time.Time) ([]byte, time.Time, error) {
	id := f.headers["message_id"]
	count, err := strconv.Atoi(f.headers["sum"])
	if err != nil || id == "" || count < 1 || count > 128 || len(f.payload) == 0 {
		return nil, now, ErrEvent
	}
	seq, err := strconv.Atoi(f.headers["seq"])
	if err != nil || seq < 0 || seq >= count {
		return nil, now, ErrEvent
	}
	if count == 1 {
		return f.payload, now, nil
	}
	group := m[id]
	if group == nil {
		if len(m) >= 16 {
			return nil, now, ErrEvent
		}
		group = &fragments{parts: make([][]byte, count), start: now}
		m[id] = group
	}
	if len(group.parts) != count || group.parts[seq] != nil || group.total+len(f.payload) > maxMessage {
		return nil, now, ErrEvent
	}
	group.parts[seq] = bytes.Clone(f.payload)
	group.received++
	group.total += len(f.payload)
	if group.received < count {
		return nil, now, nil
	}
	delete(m, id)
	return bytes.Join(group.parts, nil), group.start, nil
}

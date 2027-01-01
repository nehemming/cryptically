package qr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// ErrSet reports codes that have several files in them, for which [JoinSet] is needed.
var ErrSet = errors.New("these are codes of a manifest and its parts")

// maxSetParts is more than fit into the codes, at the smallest size that parts can have. Without a limit,
// a few codes could make many thousands of files.
const maxSetParts = 1000

// Part is one of the files that a manifest lists.
type Part struct {
	Name string
	Data []byte
}

// SplitSet returns the text of each code for a manifest and the parts that it lists. They are one series
// that starts with the manifest, and the first codes are those that have any of it. The name of the
// manifest is not in them, because it is needed to decrypt it, and can be a secret.
func SplitSet(manifest []byte, parts []Part) (texts []string, first int, err error) {
	if len(manifest) == 0 || len(parts) == 0 || len(parts) > maxSetParts {
		return nil, 0, fmt.Errorf("%w: a set needs a manifest, and from 1 to %d parts", ErrNoCodes, maxSetParts)
	}

	size := len(manifest)
	for _, part := range parts {
		if len(part.Data) == 0 {
			return nil, 0, fmt.Errorf("%w: a part is empty", ErrNoCodes)
		}

		if size += len(part.Data) + len(part.Name); size > MaxSize || len(part.Name) > math.MaxUint16 {
			return nil, 0, fmt.Errorf("%w: together, the most is %d bytes", ErrTooLarge, MaxSize)
		}
	}

	data := binary.BigEndian.AppendUint16(nil, uint16(len(parts)))    //nolint:gosec // checked above
	data = binary.BigEndian.AppendUint32(data, uint32(len(manifest))) //nolint:gosec // checked above
	data = append(data, manifest...)
	first = (len(data) + codeSize - 1) / codeSize

	for _, part := range parts {
		data = binary.BigEndian.AppendUint16(data, uint16(len(part.Name))) //nolint:gosec // checked above
		data = append(data, part.Name...)
		data = binary.BigEndian.AppendUint32(data, uint32(len(part.Data))) //nolint:gosec // checked above
		data = append(data, part.Data...)
	}

	texts, err = split(kindSet, data)

	return texts, first, err
}

// JoinSet is like [Join], and also accepts the codes from [SplitSet]. For those of a single file, there
// are no parts. Whoever made the codes chose the names of the parts, so check them before use.
func JoinSet(text string) (file []byte, parts []Part, err error) {
	kind, data, err := join(text)
	if err != nil || kind == kindFile {
		return data, nil, err
	}

	from := cutter{data: data}
	count := binary.BigEndian.Uint16(from.next(2))
	file = from.next(from.size())

	if count > maxSetParts {
		return nil, nil, ErrDamaged
	}

	for range count {
		name := from.next(int(binary.BigEndian.Uint16(from.next(2))))
		parts = append(parts, Part{Name: string(name), Data: from.next(from.size())})

		if from.short || len(parts[len(parts)-1].Data) == 0 {
			return nil, nil, ErrDamaged
		}
	}

	if from.short || len(from.data) > 0 || count == 0 {
		return nil, nil, ErrDamaged
	}

	return file, parts, nil
}

// cutter takes slices from the start of data.
type cutter struct {
	data  []byte
	short bool // it was asked for more than there is
}

func (c *cutter) next(size int) []byte {
	if c.short || size > len(c.data) {
		c.short = true

		return make([]byte, min(size, 4)) // enough for a number
	}

	next := c.data[:size:size]
	c.data = c.data[size:]

	return next
}

func (c *cutter) size() int {
	// A larger number could be below zero where int has 32 bits.
	return int(min(binary.BigEndian.Uint32(c.next(4)), MaxSize+1))
}

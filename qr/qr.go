// Package qr turns a file into QR codes, and rebuilds the file from them. It reads
// the pictures that it makes, but not photos: those need a separate QR code reader, for the text.
//
// Each code has a text such as
//
//	CRYPTQ1:ID:2:5:DATA:CHECK
//
// for the second of five. DATA is a slice of the file, in base32. ID is the start of the SHA-256
// checksum of the whole file, and CHECK is the start of the checksum of everything before it. So the
// codes can be read in any order, by any reader, and a mistake is noticed. This does not encrypt.
package qr

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/boombuler/barcode/qr"
)

const (
	// MaxCodes is the most codes that a file can need.
	MaxCodes = 999
	// MaxSize is the size of the largest file, in bytes.
	MaxSize = MaxCodes * codeSize

	// codeSize makes codes that a phone can still read from a screen.
	codeSize  = 600
	idSize    = 16
	checkSize = 5

	// pixels is the width of one module of a code, and margin is the width of the white edge, in
	// modules. The standard asks for four.
	pixels = 8
	margin = 4
)

var (
	// ErrTooLarge reports a file that needs more than [MaxCodes].
	ErrTooLarge = errors.New("the file is too large for QR codes")
	// ErrNoCodes reports text that has no codes of this kind in it.
	ErrNoCodes = errors.New("there are no codes from cryptically in this")
	// ErrMissing reports codes that were not read.
	ErrMissing = errors.New("some codes are missing")
	// ErrDamaged reports codes that do not fit together.
	ErrDamaged = errors.New("the codes are damaged")
	// ErrMixed reports codes of more than one file.
	ErrMixed = errors.New("these are codes of different files")
)

// Codes start with one of these, for a single file, for a manifest and its parts, or for a share of a
// private key.
const (
	kindFile  = "CRYPTQ1"
	kindSet   = "CRYPTS1"
	kindShare = "CRYPTK1"
)

// Only characters that a QR code can store in its compact form are used.
var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// frame matches the text of a code. It finds the end without a separator, because some readers join
// what they read.
var frame = regexp.MustCompile(`((CRYPTQ1|CRYPTS1|CRYPTK1):([A-Z2-7]{26}):(\d{1,3}):(\d{1,3}):([A-Z2-7]{2,960}):)([A-Z2-7]{8})`)

// Split returns the text of each code for a file.
func Split(data []byte) ([]string, error) { return split(kindFile, data) }

func split(kind string, data []byte) ([]string, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: it has %d bytes, and the most is %d", ErrTooLarge, len(data), MaxSize)
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("%w: the file is empty", ErrNoCodes)
	}

	total := (len(data) + codeSize - 1) / codeSize
	texts := make([]string, 0, total)

	for slice := range slices.Chunk(data, codeSize) {
		text := fmt.Sprintf("%s:%s:%d:%d:%s:", kind, identity(data), len(texts)+1, total, encoding.EncodeToString(slice))
		texts = append(texts, text+check(text))
	}

	return texts, nil
}

func identity(data []byte) string {
	sum := sha256.Sum256(data)

	return encoding.EncodeToString(sum[:idSize])
}

func check(text string) string {
	sum := sha256.Sum256([]byte(text))

	return encoding.EncodeToString(sum[:checkSize])
}

// Join returns the file that codes have the parts of. The text can have them in any order, more than
// once, and with anything in between.
func Join(text string) ([]byte, error) {
	kind, data, err := join(text)
	if err == nil && kind == kindSet {
		return nil, ErrSet
	}

	return data, err
}

// join returns what the codes of one file or set have in them.
func join(text string) (kind string, data []byte, err error) {
	found, err := collect(text)
	if err != nil {
		return "", nil, err
	}

	if found[0].kind == kindShare {
		return "", nil, ErrShare
	}

	data, err = found[0].join()

	return found[0].kind, data, err
}

// series is the codes that belong together.
type series struct {
	kind, id string
	total    int
	parts    map[int][]byte // by number, so that a false total takes no memory
}

// collect returns every series that the text has codes of, and at least one.
func collect(text string) ([]*series, error) {
	var all []*series

	for _, found := range frame.FindAllStringSubmatch(text, -1) {
		body, kind, id, sum := found[1], found[2], found[3], found[7]
		if check(body) != sum {
			return nil, fmt.Errorf("%w: code %s was not read correctly", ErrDamaged, found[4])
		}

		number, _ := strconv.Atoi(found[4]) // the expression allows digits only
		total, _ := strconv.Atoi(found[5])

		at := slices.IndexFunc(all, func(s *series) bool { return s.kind == kind && s.id == id })
		if at < 0 {
			// Only the sheets of a key can be several series.
			if len(all) > 0 && (kind != kindShare || all[0].kind != kindShare) || len(all) == MaxShares {
				return nil, ErrMixed
			}

			at = len(all)
			all = append(all, &series{kind: kind, id: id, total: total, parts: map[int][]byte{}})
		}

		slice, err := encoding.DecodeString(found[6])
		if err != nil || total != all[at].total || number < 1 || number > total {
			return nil, ErrDamaged
		}

		all[at].parts[number] = slice
	}

	if len(all) == 0 {
		return nil, ErrNoCodes
	}

	return all, nil
}

func (s *series) join() ([]byte, error) {
	var (
		missing []string
		data    []byte
	)

	for number := 1; number <= s.total; number++ {
		part, found := s.parts[number]
		if !found {
			missing = append(missing, strconv.Itoa(number))
		}

		data = append(data, part...)
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: %s of %d", ErrMissing, strings.Join(missing, ", "), s.total)
	}

	if identity(data) != s.id {
		return nil, ErrDamaged
	}

	return data, nil
}

// WritePNG draws one text from [Split] as a QR code.
func WritePNG(to io.Writer, text string) error {
	// Level M still works if 15% of the code cannot be read.
	code, err := qr.Encode(text, qr.M, qr.AlphaNumeric)
	if err != nil {
		return fmt.Errorf("make QR code: %w", err)
	}

	modules := code.Bounds().Dx()
	width := (modules + 2*margin) * pixels
	picture := image.NewPaletted(image.Rect(0, 0, width, width), color.Palette{color.White, color.Black})

	for y := range width {
		for x := range width {
			at := image.Pt(x/pixels-margin, y/pixels-margin)
			if at.In(image.Rect(0, 0, modules, modules)) && code.At(at.X, at.Y) == color.Black {
				picture.SetColorIndex(x, y, 1)
			}
		}
	}

	if err := png.Encode(to, picture); err != nil {
		return fmt.Errorf("write PNG: %w", err)
	}

	return nil
}

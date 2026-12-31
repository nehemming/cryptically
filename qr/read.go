package qr

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
	"slices"
	"strings"
)

// ErrPicture reports a picture that [ReadPNG] cannot read.
var ErrPicture = errors.New("this is not a clear picture of one QR code from cryptically")

const (
	pngHeader = "\x89PNG\r\n\x1a\n"

	// maxPixels is more than a large screen has. It limits the memory that a small file can use.
	maxPixels = 16 << 20

	// alphabet has the characters of the alphanumeric mode, in the order of their values.
	alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
)

// For level M, these are the number of blocks in each version from 1 to 40, and the bytes for error
// correction in each block.
var (
	blockCounts = [...]int{
		1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
		17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
	}
	correctionSizes = [...]int{
		10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
		26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
	}
)

// IsPNG reports whether data starts like a PNG file.
func IsPNG(data []byte) bool { return bytes.HasPrefix(data, []byte(pngHeader)) }

// ReadPNG returns the text of a code that [WritePNG] drew. The picture can have another size or a wider
// margin, but has to be straight and sharp, with nothing else in it. This is not for photos. It does not
// repair errors: [Join] notices them.
func ReadPNG(data []byte) (string, error) {
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrPicture, err)
	}

	if config.Width > maxPixels/config.Height {
		return "", fmt.Errorf("%w: it is too large", ErrPicture)
	}

	picture, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrPicture, err)
	}

	code, ok := findSymbol(picture)
	if !ok {
		return "", ErrPicture
	}

	text, ok := code.text()
	if !ok {
		return "", ErrPicture
	}

	return text, nil
}

// symbol is the grid of a QR code.
type symbol struct {
	size    int // in modules
	version int
	dark    []bool
}

func (s *symbol) at(x, y int) bool { return s.dark[y*s.size+x] }

func isDark(picture image.Image, x, y int) bool {
	r, g, b, a := picture.At(x, y).RGBA()

	return (r+g+b)/3+0xffff-a < 0x8000 // on a white page, if it is transparent
}

// findSymbol takes everything that is dark as the code, and samples the center of each module.
func findSymbol(picture image.Image) (*symbol, bool) {
	var box image.Rectangle

	bounds := picture.Bounds()
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			if isDark(picture, x, y) {
				box = box.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}

	// The top left corner is a square of seven modules. Its first pixel can be pale, if the picture was
	// made smaller.
	start := 0
	for start < box.Dx() && !isDark(picture, box.Min.X+start, box.Min.Y+start) {
		start++
	}

	corner := start
	for corner < box.Dx() && isDark(picture, box.Min.X+corner, box.Min.Y+start) {
		corner++
	}

	// Its last row continues as a line of alternating modules, which gives the size of the code.
	line := box.Min.Y + corner*13/14
	runs := 1

	for x := box.Min.X + 1; x < box.Max.X; x++ {
		if isDark(picture, x, line) != isDark(picture, x-1, line) {
			runs++
		}
	}

	size := runs + 12
	version := (size - 17) / 4

	if version < 1 || version > len(blockCounts) || size != 17+4*version || box.Dx() < size || box.Dy() < size {
		return nil, false
	}

	code := &symbol{size: size, version: version, dark: make([]bool, 0, size*size)}

	for y := range size {
		for x := range size {
			code.dark = append(code.dark, isDark(picture,
				box.Min.X+(2*x+1)*box.Dx()/(2*size), box.Min.Y+(2*y+1)*box.Dy()/(2*size)))
		}
	}

	return code, true
}

// text decodes the grid.
func (s *symbol) text() (string, bool) {
	// The first bits of the format are the level and the mask.
	format := 0
	for x := range 5 {
		format = format<<1 | bit(s.at(x, 8))
	}

	format ^= 0b10101
	if format>>3 != 0 { // level M
		return "", false
	}

	return decodeText(s.deinterleave(s.codewords(format&7)), s.version)
}

func bit(dark bool) int {
	if dark {
		return 1
	}

	return 0
}

// codewords reads the bytes, in columns of two modules that go up and down from the right.
func (s *symbol) codewords(mask int) []byte {
	var (
		words []byte
		word  byte
		count int
	)

	centers := s.alignments()
	up := true

	for right := s.size - 1; right > 0; right -= 2 {
		if right == 6 {
			right-- // the vertical line of alternating modules
		}

		for i := range s.size {
			y := i
			if up {
				y = s.size - 1 - i
			}

			for _, x := range [...]int{right, right - 1} {
				if s.isPattern(x, y, centers) {
					continue
				}

				word = word<<1 | byte(bit(s.at(x, y) != masked(mask, x, y))) //nolint:gosec // 0 or 1

				if count++; count%8 == 0 {
					words = append(words, word)
				}
			}
		}

		up = !up
	}

	return words
}

// alignments returns the rows and columns that have the small squares.
func (s *symbol) alignments() []int {
	if s.version == 1 {
		return nil
	}

	count := s.version/7 + 2
	step := (s.version*4 + count*2 + 1) / (count*2 - 2) * 2

	if s.version == 32 {
		step = 26 // the standard has an exception
	}

	centers := []int{6}
	for i := count - 2; i >= 0; i-- {
		centers = append(centers, s.size-7-i*step)
	}

	return centers
}

// isPattern reports a module that has no data, because it helps readers to find and measure the code.
func (s *symbol) isPattern(x, y int, centers []int) bool {
	end := s.size - 8

	switch {
	case x == 6 || y == 6, x < 9 && y < 9, x >= end && y < 9, x < 9 && y >= end:
		return true
	case s.version >= 7 && (x >= end-3 && y < 6 || y >= end-3 && x < 6):
		return true
	}

	near := func(at int) int {
		return slices.IndexFunc(centers, func(center int) bool { return at >= center-2 && at <= center+2 })
	}

	column, row, last := near(x), near(y), len(centers)-1

	// Three of the corners have a large square instead.
	return column >= 0 && row >= 0 &&
		(column != 0 || row != 0) && (column != 0 || row != last) && (column != last || row != 0)
}

func masked(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

// deinterleave returns the data. The code has the first byte of each block, then the second of each, and
// so on. The last blocks can have one more than the others. Error correction comes after the data.
func (s *symbol) deinterleave(words []byte) []byte {
	blocks := blockCounts[s.version-1]
	short := len(words)/blocks - correctionSizes[s.version-1]
	long := len(words) % blocks

	data := make([]byte, 0, short*blocks+long)

	for block := range blocks {
		for i := range short {
			data = append(data, words[i*blocks+block])
		}

		if extra := block - (blocks - long); extra >= 0 {
			data = append(data, words[short*blocks+extra])
		}
	}

	return data
}

// decodeText reads one segment of the alphanumeric mode, which is all that [WritePNG] makes.
func decodeText(data []byte, version int) (string, bool) {
	position := 0
	next := func(count int) int {
		value := 0

		for range count {
			value <<= 1
			if position < len(data)*8 {
				value |= int(data[position/8]>>(7-position%8)) & 1
			}

			position++
		}

		return value
	}

	if next(4) != 2 {
		return "", false
	}

	lengthBits := 9
	if version >= 27 {
		lengthBits = 13
	} else if version >= 10 {
		lengthBits = 11
	}

	length := next(lengthBits)
	if position+length/2*11+length%2*6 > len(data)*8 {
		return "", false
	}

	var text strings.Builder

	for ; length > 1; length -= 2 {
		pair := next(11)
		if pair >= len(alphabet)*len(alphabet) {
			return "", false
		}

		text.WriteByte(alphabet[pair/len(alphabet)])
		text.WriteByte(alphabet[pair%len(alphabet)])
	}

	if length == 1 {
		last := next(6)
		if last >= len(alphabet) {
			return "", false
		}

		text.WriteByte(alphabet[last])
	}

	return text.String(), true
}

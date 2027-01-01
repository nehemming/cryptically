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

// formats has the format bits of level M, for each mask.
var formats = [...]int{0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0}

// IsPNG reports whether data starts like a PNG file.
func IsPNG(data []byte) bool { return bytes.HasPrefix(data, []byte(pngHeader)) }

// ReadPNG returns the text of a code that [WritePNG] drew. The picture can have another size or a wider
// margin, can be turned by 90, 180 or 270 degrees, and can be mirrored. It has to be sharp, with nothing
// else in it. Any other angle, a skew and photos need a separate reader. It does not repair errors: [Join]
// notices them.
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

	text, ok := decodeText(code.deinterleave(code.codewords()), code.version)
	if !ok {
		return "", ErrPicture
	}

	return text, nil
}

// symbol is the grid of a QR code.
type symbol struct {
	size    int // in modules
	version int
	mask    int
	dark    []bool
}

func (s *symbol) at(x, y int) bool { return s.dark[y*s.size+x] }

func isDark(picture image.Image, x, y int) bool {
	r, g, b, a := picture.At(x, y).RGBA()

	return (r+g+b)/3+0xffff-a < 0x8000 // on a white page, if it is transparent
}

// view is the part of a picture that has the code, after some quarter turns.
type view struct {
	picture image.Image
	box     image.Rectangle
	turns   int
}

func (v *view) size() (width, height int) {
	if v.turns%2 == 1 {
		return v.box.Dy(), v.box.Dx()
	}

	return v.box.Dx(), v.box.Dy()
}

func (v *view) isDark(x, y int) bool {
	right, bottom := v.box.Dx()-1, v.box.Dy()-1

	switch v.turns {
	case 1:
		x, y = y, bottom-x
	case 2:
		x, y = right-x, bottom-y
	case 3:
		x, y = right-y, x
	}

	return isDark(v.picture, v.box.Min.X+x, v.box.Min.Y+y)
}

// findSymbol takes everything that is dark as the code, and finds which way up it is.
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

	for turns := range 4 {
		code, ok := (&view{picture: picture, box: box, turns: turns}).sample()
		if !ok || !code.hasCorners() {
			continue
		}

		// A mirrored code has its large squares in the same corners. Only the format shows the difference.
		if code.readFormat() {
			return code, true
		}

		code.flip()

		return code, code.readFormat()
	}

	return nil, false
}

// sample measures the code, and takes the center of each module.
func (v *view) sample() (*symbol, bool) {
	width, height := v.size()

	// The top left corner is a square of seven modules. Its first pixel can be pale, if the picture was
	// made smaller.
	start := 0
	for start < min(width, height) && !v.isDark(start, start) {
		start++
	}

	corner := start
	for corner < width && start < height && v.isDark(corner, start) {
		corner++
	}

	// Its last row continues as a line of alternating modules, which gives the size of the code.
	line := corner * 13 / 14
	if line >= height {
		return nil, false
	}

	runs := 1

	for x := 1; x < width; x++ {
		if v.isDark(x, line) != v.isDark(x-1, line) {
			runs++
		}
	}

	size := runs + 12
	version := (size - 17) / 4

	if version < 1 || version > len(blockCounts) || size != 17+4*version || width < size || height < size {
		return nil, false
	}

	code := &symbol{size: size, version: version, dark: make([]bool, 0, size*size)}

	for y := range size {
		for x := range size {
			code.dark = append(code.dark, v.isDark((2*x+1)*width/(2*size), (2*y+1)*height/(2*size)))
		}
	}

	return code, true
}

// hasCorners reports whether the large squares are in every corner but the bottom right.
func (s *symbol) hasCorners() bool {
	far := s.size - 7

	return s.hasSquare(0, 0) && s.hasSquare(far, 0) && s.hasSquare(0, far)
}

func (s *symbol) hasSquare(left, top int) bool {
	for y := range 7 {
		for x := range 7 {
			// A dark square of three modules, a light ring, and a dark ring.
			ring := max(x-3, 3-x, y-3, 3-y)
			if s.at(left+x, top+y) != (ring != 2) {
				return false
			}
		}
	}

	return true
}

// flip swaps the rows and the columns.
func (s *symbol) flip() {
	for y := range s.size {
		for x := range y {
			a, b := y*s.size+x, x*s.size+y
			s.dark[a], s.dark[b] = s.dark[b], s.dark[a]
		}
	}
}

// readFormat finds the mask. It reports false if the 15 bits beside the top left corner are not a format
// of level M. No such format is also one when it is read backwards, as it is in a mirrored code.
func (s *symbol) readFormat() bool {
	format := 0

	for i := range 9 {
		if i != 6 { // the line of alternating modules
			format = format<<1 | bit(s.at(i, 8))
		}
	}

	for i := 7; i >= 0; i-- {
		if i != 6 {
			format = format<<1 | bit(s.at(8, i))
		}
	}

	s.mask = slices.Index(formats[:], format)

	return s.mask >= 0
}

func bit(dark bool) int {
	if dark {
		return 1
	}

	return 0
}

// codewords reads the bytes, in columns of two modules that go up and down from the right.
func (s *symbol) codewords() []byte {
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

				word = word<<1 | byte(bit(s.at(x, y) != masked(s.mask, x, y))) //nolint:gosec // 0 or 1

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

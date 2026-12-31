package qr_test

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"

	"github.com/nehemming/cryptically/qr"
)

func draw(t testing.TB, text string) []byte {
	t.Helper()

	var picture bytes.Buffer
	if err := qr.WritePNG(&picture, text); err != nil {
		t.Fatal(err)
	}

	return picture.Bytes()
}

func encode(t testing.TB, picture image.Image) []byte {
	t.Helper()

	var data bytes.Buffer
	if err := png.Encode(&data, picture); err != nil {
		t.Fatal(err)
	}

	return data.Bytes()
}

// redraw makes a picture of the same size, with the pixel that from gives for each position.
func redraw(original image.Image, from func(x, y int) (int, int)) *image.Gray {
	changed := image.NewGray(original.Bounds())

	for y := range changed.Rect.Dy() {
		for x := range changed.Rect.Dx() {
			changed.SetGray(x, y, color.Gray{Y: 255})

			if at := image.Pt(from(x, y)); at.In(changed.Rect) {
				changed.Set(x, y, original.At(at.X, at.Y))
			}
		}
	}

	return changed
}

// turns has every way to turn and mirror a picture. The last pixel of a row is at end.
var turns = []struct {
	name string
	from func(x, y, end int) (int, int)
}{
	{"90 degrees", func(x, y, end int) (int, int) { return y, end - x }},
	{"180 degrees", func(x, y, end int) (int, int) { return end - x, end - y }},
	{"270 degrees", func(x, y, end int) (int, int) { return end - y, x }},
	{"mirrored", func(x, y, end int) (int, int) { return end - x, y }},
	{"mirrored and 90 degrees", func(x, y, _ int) (int, int) { return y, x }},
	{"mirrored and 180 degrees", func(x, y, end int) (int, int) { return x, end - y }},
	{"mirrored and 270 degrees", func(x, y, end int) (int, int) { return end - y, end - x }},
}

// turn changes a picture in one of those ways.
func turn(t testing.TB, data []byte, way int) []byte {
	t.Helper()

	original, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	end := original.Bounds().Dx() - 1

	return encode(t, redraw(original, func(x, y int) (int, int) { return turns[way].from(x, y, end) }))
}

// TestReadPNG reads codes of every version from 1 to 40, with different masks, and one turn of each.
func TestReadPNG(t *testing.T) {
	const characters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

	sizes := map[int]bool{}
	count := 0

	for length := 1; length <= 3391; length += 1 + length/25 {
		var text strings.Builder
		for i := range length {
			text.WriteByte(characters[(i*i+length)%len(characters)])
		}

		data := draw(t, text.String())

		config, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}

		sizes[config.Width] = true

		if got, err := qr.ReadPNG(data); err != nil || got != text.String() {
			t.Fatalf("%d characters: got %q, %v", length, got, err)
		}

		way := count % len(turns)
		count++

		if got, err := qr.ReadPNG(turn(t, data, way)); err != nil || got != text.String() {
			t.Fatalf("%d characters, %s: got %q, %v", length, turns[way].name, got, err)
		}
	}

	if len(sizes) != 40 {
		t.Errorf("it tried %d versions", len(sizes))
	}
}

// TestReadChangedPicture has other sizes, colors and margins, as after a screenshot.
func TestReadChangedPicture(t *testing.T) {
	_, texts := split(t, 600)

	original, err := png.Decode(bytes.NewReader(draw(t, texts[0])))
	if err != nil {
		t.Fatal(err)
	}

	width := original.Bounds().Dx()

	for _, size := range []int{width / 2, width * 7 / 10, width * 3 / 2} {
		changed := image.NewNRGBA(image.Rect(0, 0, size+90, size+40))

		for y := range size {
			for x := range size {
				if r, _, _, _ := original.At(x*width/size, y*width/size).RGBA(); r == 0 {
					changed.Set(x+70, y+10, color.NRGBA{R: 40, B: 60, A: 255}) // the rest is transparent
				}
			}
		}

		if got, err := qr.ReadPNG(encode(t, changed)); err != nil || got != texts[0] {
			t.Errorf("size %d of %d: got %q, %v", size, width, got, err)
		}
	}
}

// TestReadSmallerPicture has the gray edges that an image editor makes.
func TestReadSmallerPicture(t *testing.T) {
	_, texts := split(t, 600)

	original, err := png.Decode(bytes.NewReader(draw(t, texts[0])))
	if err != nil {
		t.Fatal(err)
	}

	width := original.Bounds().Dx()

	for percent := 40; percent < 100; percent += 3 {
		size := width * percent / 100
		smaller := image.NewGray(image.Rect(0, 0, size, size))

		for y := range size {
			for x := range size {
				// The average of the pixels that this one covers, from 16 samples.
				light := 0

				for i := range 16 {
					r, _, _, _ := original.At((4*x+i%4)*width/(4*size), (4*y+i/4)*width/(4*size)).RGBA()
					light += int(r >> 8)
				}

				smaller.SetGray(x, y, color.Gray{Y: uint8(light / 16)})
			}
		}

		data := encode(t, smaller)
		if got, err := qr.ReadPNG(data); err != nil || got != texts[0] {
			t.Errorf("%d%%: got %q, %v", percent, got, err)
		}

		for way := range turns {
			if got, err := qr.ReadPNG(turn(t, data, way)); err != nil || got != texts[0] {
				t.Errorf("%d%%, %s: got %q, %v", percent, turns[way].name, got, err)
			}
		}
	}
}

func TestReadOtherPicture(t *testing.T) {
	_, texts := split(t, 600)
	code := draw(t, texts[0])

	black := image.NewGray(image.Rect(0, 0, 300, 300))
	white := image.NewGray(black.Rect)

	for i := range white.Pix {
		white.Pix[i] = 255
	}

	original, err := png.Decode(bytes.NewReader(code))
	if err != nil {
		t.Fatal(err)
	}

	// These need a reader for photos.
	tilted := redraw(original, func(x, y int) (int, int) { return x + y/20, y - x/20 })
	skewed := redraw(original, func(x, y int) (int, int) { return x - y/20, y })
	stretched := redraw(original, func(x, y int) (int, int) { return x, y * 3 / 2 })

	huge := encode(t, image.NewGray(image.Rect(0, 0, 4097, 4097)))

	for name, data := range map[string][]byte{
		"nothing": nil, "text": []byte("hello"), "short": code[:len(code)/2],
		"black": encode(t, black), "white": encode(t, white), "huge": huge,
		"tilted": encode(t, tilted), "skewed": encode(t, skewed), "stretched": encode(t, stretched),
	} {
		if got, err := qr.ReadPNG(data); !errors.Is(err, qr.ErrPicture) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}

	if !qr.IsPNG(code) || qr.IsPNG([]byte(texts[0])) {
		t.Error("IsPNG is wrong")
	}
}

// FuzzReadPNG changes modules of a code, which must never stop the program.
func FuzzReadPNG(f *testing.F) {
	_, texts := split(f, 60)
	code := draw(f, texts[0])

	f.Add([]byte{0, 0, 8, 0, 8, 1})

	f.Fuzz(func(t *testing.T, changes []byte) {
		decoded, err := png.Decode(bytes.NewReader(code))
		if err != nil {
			t.Fatal(err)
		}

		picture, _ := decoded.(*image.Paletted)

		for ; len(changes) >= 3; changes = changes[3:] {
			for y := range 8 {
				for x := range 8 {
					picture.SetColorIndex(int(changes[0])*8+x, int(changes[1])*8+y, changes[2]&1)
				}
			}
		}

		_, _ = qr.ReadPNG(encode(t, picture))
	})
}

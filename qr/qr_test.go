package qr_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"image/png"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nehemming/cryptically/qr"
)

func split(t *testing.T, size int) ([]byte, []string) {
	t.Helper()

	data := make([]byte, size)
	_, _ = rand.Read(data)

	texts, err := qr.Split(data)
	if err != nil {
		t.Fatal(err)
	}

	return data, texts
}

func TestRoundTrip(t *testing.T) {
	for size, want := range map[int]int{1: 1, 599: 1, 600: 1, 601: 2, 5000: 9, qr.MaxSize: qr.MaxCodes} {
		data, texts := split(t, size)
		if len(texts) != want {
			t.Errorf("%d bytes: got %d codes", size, len(texts))
		}

		for _, text := range texts {
			if !regexp.MustCompile(`^[0-9A-Z:]+$`).MatchString(text) {
				t.Fatalf("not in the compact form: %s", text)
			}
		}

		slices.Reverse(texts)

		// Some readers put nothing between codes, and others add text of their own. All can read twice.
		for _, between := range []string{"", "\n", " QR code: "} {
			if got, err := qr.Join(strings.Join(append(texts, texts[0]), between)); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%d bytes, %q: got %d bytes, %v", size, between, len(got), err)
			}
		}
	}
}

func TestProblems(t *testing.T) {
	_, texts := split(t, 2000)
	_, others := split(t, 2000)

	changed := []byte(texts[1])
	changed[60] = 'A' + (changed[60]-'A'+1)%26

	for name, test := range map[string]struct {
		text string
		want error
	}{
		"nothing": {"hello", qr.ErrNoCodes},
		"missing": {texts[0] + texts[2], qr.ErrMissing},
		"mixed":   {texts[0] + others[1], qr.ErrMixed},
		"changed": {texts[0] + string(changed), qr.ErrDamaged},
	} {
		if _, err := qr.Join(test.text); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	if _, err := qr.Join(texts[0] + texts[2]); err == nil || !strings.Contains(err.Error(), "2, 4 of 4") {
		t.Errorf("it does not say which are missing: %v", err)
	}

	if _, err := qr.Split(nil); !errors.Is(err, qr.ErrNoCodes) {
		t.Errorf("empty: got %v", err)
	}

	if _, err := qr.Split(make([]byte, qr.MaxSize+1)); !errors.Is(err, qr.ErrTooLarge) {
		t.Errorf("large: got %v", err)
	}
}

func TestPicture(t *testing.T) {
	_, texts := split(t, 600)

	var out bytes.Buffer
	if err := qr.WritePNG(&out, texts[0]); err != nil {
		t.Fatal(err)
	}

	picture, err := png.Decode(&out)
	if err != nil {
		t.Fatal(err)
	}

	dark := func(x, y int) bool { r, _, _, _ := picture.At(x, y).RGBA(); return r == 0 }

	// The edge is white, and a finder pattern starts in the corner that it leaves.
	if dark(31, 31) || !dark(32, 32) || dark(41, 41) || !dark(56, 56) || !dark(picture.Bounds().Dx()-33, 32) {
		t.Error("the finder patterns are not where they should be")
	}

	if err := qr.WritePNG(&out, strings.Repeat("A", 5000)); err == nil {
		t.Error("it made a code that is too large")
	}
}

func FuzzJoin(f *testing.F) {
	texts, _ := qr.Split(make([]byte, 1000))
	f.Add(strings.Join(texts, ""))
	f.Add("CRYPTQ1:AAAAAAAAAAAAAAAAAAAAAAAAAA:0:0:AA:AAAAAAAA")

	f.Fuzz(func(t *testing.T, text string) {
		data, err := qr.Join(text)
		if err != nil {
			return
		}

		if _, err := qr.Split(data); err != nil {
			t.Errorf("it joined what cannot be split: %v", err)
		}
	})
}

// crafted returns a code whose checksum is right, whatever it says.
func crafted(id string, number, total int, data string) string {
	text := fmt.Sprintf("CRYPTQ1:%s:%d:%d:%s:", id, number, total, data)
	sum := sha256.Sum256([]byte(text))

	return text + base32.StdEncoding.EncodeToString(sum[:5])
}

func TestCraftedCodes(t *testing.T) {
	id := strings.Repeat("A", 26)

	for name, text := range map[string]string{
		"no such number":     crafted(id, 3, 2, "ME"),
		"number zero":        crafted(id, 0, 1, "ME"),
		"no codes in all":    crafted(id, 1, 0, "ME"),
		"different totals":   crafted(id, 1, 2, "ME") + crafted(id, 2, 3, "ME"),
		"not base32":         crafted(id, 1, 1, "MEE"),
		"of another content": crafted(id, 1, 1, "ME"),
	} {
		if data, err := qr.Join(text); !errors.Is(err, qr.ErrDamaged) {
			t.Errorf("%s: got %q, %v", name, data, err)
		}
	}
}

func TestPictureCannotBeWritten(t *testing.T) {
	_, texts := split(t, 10)
	reader, writer := io.Pipe()
	_ = reader.Close()

	if err := qr.WritePNG(writer, texts[0]); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("got %v", err)
	}
}

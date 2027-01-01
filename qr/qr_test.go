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
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nehemming/cryptically/qr"
)

func split(t testing.TB, size int) ([]byte, []string) {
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

// TestFalseTotals has many codes that each say they are one of 999. This must not take memory for all.
func TestFalseTotals(t *testing.T) {
	// The race detector adds much to both, so only the difference counts.
	honest, false999 := memoryFor(t, 2), memoryFor(t, 999)
	if false999 > honest+100<<20 {
		t.Errorf("it used %d MB, and %d MB for small totals", false999>>20, honest>>20)
	}
}

// memoryFor returns the bytes that it takes to refuse codes of many files and keys.
func memoryFor(t *testing.T, total int) uint64 {
	t.Helper()

	var files, keys strings.Builder

	for i := range 20000 {
		id := encodingForTest.EncodeToString(fmt.Appendf(nil, "%016d", i))
		files.WriteString(crafted(id, 1, total, "ME"))

		body := fmt.Sprintf("CRYPTK1:%s:1:%d:ME:", id, total)
		sum := sha256.Sum256([]byte(body))
		keys.WriteString(body + encodingForTest.EncodeToString(sum[:5]))
	}

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	if _, err := qr.Join(files.String()); !errors.Is(err, qr.ErrMixed) {
		t.Errorf("files: got %v", err)
	}

	if _, err := qr.JoinShares(keys.String()); !errors.Is(err, qr.ErrMixed) {
		t.Errorf("keys: got %v", err)
	}

	runtime.ReadMemStats(&after)

	return after.TotalAlloc - before.TotalAlloc
}

var encodingForTest = base32.StdEncoding.WithPadding(base32.NoPadding)

func TestSet(t *testing.T) {
	manifest, _ := split(t, 700)
	one, _ := split(t, 1300)
	two, _ := split(t, 5)
	want := []qr.Part{{Name: "one.encoded", Data: one}, {Name: "two.encoded", Data: two}}

	texts, first, err := qr.SplitSet(manifest, want)
	if err != nil || first != 2 || len(texts) != 4 {
		t.Fatalf("got %d codes, %d first, %v", len(texts), first, err)
	}

	// The first codes are enough for the manifest, and are where it is.
	slices.Reverse(texts)

	got, parts, err := qr.JoinSet(strings.Join(texts, "\n"))
	if err != nil || !bytes.Equal(got, manifest) || !slices.EqualFunc(parts, want, func(a, b qr.Part) bool { return a.Name == b.Name && bytes.Equal(a.Data, b.Data) }) {
		t.Errorf("got %d bytes, %d parts, %v", len(got), len(parts), err)
	}

	if _, err := qr.Join(strings.Join(texts, "")); !errors.Is(err, qr.ErrSet) {
		t.Errorf("as one file: got %v", err)
	}

	if _, _, err := qr.JoinSet(texts[0]); !errors.Is(err, qr.ErrMissing) {
		t.Errorf("one code: got %v", err)
	}

	_, single := split(t, 1000)
	if data, parts, err := qr.JoinSet(strings.Join(single, "")); len(data) != 1000 || parts != nil || err != nil {
		t.Errorf("single file: got %d bytes, %v, %v", len(data), parts, err)
	}

	if _, _, err := qr.JoinSet(single[0] + texts[0]); !errors.Is(err, qr.ErrMixed) {
		t.Errorf("mixed: got %v", err)
	}

	if _, _, err := qr.SplitSet(manifest, nil); err == nil {
		t.Error("it made a set without parts")
	}

	if _, _, err := qr.SplitSet(manifest, []qr.Part{{Data: make([]byte, qr.MaxSize)}}); !errors.Is(err, qr.ErrTooLarge) {
		t.Errorf("large: got %v", err)
	}
}

// TestCraftedSets has codes that are right, around a list of files that is not.
func TestCraftedSets(t *testing.T) {
	for name, data := range map[string]string{
		"empty":          "x",
		"no parts":       "\x00\x00\x00\x00\x00\x01m",
		"large manifest": "\x00\x01\xff\xff\xff\xffm",
		"no name":        "\x00\x01\x00\x00\x00\x01m",
		"long name":      "\x00\x01\x00\x00\x00\x01m\xff\xffa",
		"large part":     "\x00\x01\x00\x00\x00\x01m\x00\x01a\xff\xff\xff\xffb",
		"more parts":     "\xff\xff\x00\x00\x00\x01m\x00\x01a\x00\x00\x00\x01b",
		"empty part":     "\x00\x01\x00\x00\x00\x01m\x00\x01a\x00\x00\x00\x00",
		"too many":       "\x03\xe9\x00\x00\x00\x01m" + strings.Repeat("\x00\x01a\x00\x00\x00\x01b", 50),
		"more data":      "\x00\x01\x00\x00\x00\x01m\x00\x01a\x00\x00\x00\x01bc",
	} {
		sum := sha256.Sum256([]byte(data))
		encoding := base32.StdEncoding.WithPadding(base32.NoPadding)
		text := strings.Replace(crafted(encoding.EncodeToString(sum[:16]), 1, 1, encoding.EncodeToString([]byte(data))), "CRYPTQ1", "CRYPTS1", 1)
		body := text[:len(text)-8]
		again := sha256.Sum256([]byte(body))

		if _, parts, err := qr.JoinSet(body + base32.StdEncoding.EncodeToString(again[:5])); !errors.Is(err, qr.ErrDamaged) {
			t.Errorf("%s: got %v, %v", name, parts, err)
		}
	}
}

func FuzzJoinSet(f *testing.F) {
	f.Add([]byte("\x00\x01\x00\x00\x00\x01m\x00\x01a\x00\x00\x00\x01b"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || len(data) > 600 {
			return
		}

		sum := sha256.Sum256(data)
		encoding := base32.StdEncoding.WithPadding(base32.NoPadding)
		body := fmt.Sprintf("CRYPTS1:%s:1:1:%s:", encoding.EncodeToString(sum[:16]), encoding.EncodeToString(data))
		check := sha256.Sum256([]byte(body))

		manifest, parts, err := qr.JoinSet(body + encoding.EncodeToString(check[:5]))
		if err != nil || len(manifest) == 0 {
			return
		}

		texts, _, err := qr.SplitSet(manifest, parts)
		if err != nil || len(texts) != 1 {
			t.Errorf("it joined what cannot be split: %d, %v", len(texts), err)
		}
	})
}

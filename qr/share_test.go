package qr_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nehemming/cryptically/qr"
)

func shares(t testing.TB, key []byte, total, needed int) [][]string {
	t.Helper()

	texts, err := qr.SplitShares(key, total, needed)
	if err != nil {
		t.Fatal(err)
	}

	return texts
}

func joined(sheets ...[]string) string { return strings.Join(slices.Concat(sheets...), "\n") }

func TestShares(t *testing.T) {
	key := []byte(strings.Repeat("a private key ", 100)) // needs three codes on each sheet
	sheets := shares(t, key, 5, 3)

	if len(sheets) != 5 || len(sheets[0]) != 3 {
		t.Fatalf("got %d sheets, %d codes", len(sheets), len(sheets[0]))
	}

	for name, text := range map[string]string{
		"first":                   joined(sheets[:3]...),
		"last, in other order":    joined(sheets[4], sheets[2], sheets[3]),
		"all":                     joined(sheets...),
		"one twice":               joined(sheets[0], sheets[1], sheets[1], sheets[4]),
		"one more, not all there": joined(sheets[0], sheets[1], sheets[2], sheets[3][:1]),
	} {
		if got, err := qr.JoinShares(text); err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}

	again := shares(t, key, 5, 3)
	_, file := split(t, 100)

	for name, test := range map[string]struct {
		text string
		want error
	}{
		"nothing":      {"", qr.ErrNoCodes},
		"too few":      {joined(sheets[:2]...), qr.ErrTooFew},
		"one twice":    {joined(sheets[0], sheets[0], sheets[1]), qr.ErrTooFew},
		"not complete": {joined(sheets[0], sheets[1], sheets[2][1:]), qr.ErrMissing},
		"only a piece": {joined(sheets[0][1:]), qr.ErrMissing},
		"split again":  {joined(sheets[0], sheets[1], again[2]), qr.ErrSheets},
		"a file":       {joined(sheets[0], sheets[1], sheets[2], file), qr.ErrMixed},
		"only a file":  {joined(file), qr.ErrNotShare},
	} {
		if got, err := qr.JoinShares(test.text); got != nil || !errors.Is(err, test.want) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}

	if _, err := qr.JoinShares(joined(sheets[:2]...)); !strings.Contains(err.Error(), "3 are needed, and 2") {
		t.Errorf("got %v", err)
	}

	if _, _, err := qr.JoinSet(joined(sheets...)); !errors.Is(err, qr.ErrShare) {
		t.Errorf("as a file: got %v", err)
	}
}

func TestImpossibleShares(t *testing.T) {
	for _, numbers := range [][2]int{{1, 1}, {5, 1}, {2, 3}, {256, 3}, {-1, -1}} {
		if _, err := qr.SplitShares([]byte("key"), numbers[0], numbers[1]); !errors.Is(err, qr.ErrSheets) {
			t.Errorf("%v: got %v", numbers, err)
		}
	}

	if _, err := qr.SplitShares(nil, 3, 2); !errors.Is(err, qr.ErrSheets) {
		t.Errorf("empty: got %v", err)
	}

	if _, err := qr.SplitShares(make([]byte, qr.MaxSize), 3, 2); !errors.Is(err, qr.ErrTooLarge) {
		t.Errorf("large: got %v", err)
	}
}

// sheet returns a code with correct checksums, around a share that is not from SplitShares.
func sheet(data []byte) string {
	encoding := base32.StdEncoding.WithPadding(base32.NoPadding)
	sum := sha256.Sum256(data)
	body := fmt.Sprintf("CRYPTK1:%s:1:1:%s:", encoding.EncodeToString(sum[:16]), encoding.EncodeToString(data))
	check := sha256.Sum256([]byte(body))

	return body + encoding.EncodeToString(check[:5])
}

// TestCraftedShares is for somebody who has one of the sheets, and brings another in its place.
func TestCraftedShares(t *testing.T) {
	set := strings.Repeat("s", 16)
	long := strings.Repeat("x", 40)

	for name, test := range map[string]struct {
		texts []string
		want  error
	}{
		"no data":          {[]string{set + "\x02\x02\x01"}, qr.ErrDamaged},
		"none needed":      {[]string{set + "\x00\x02\x01" + long}, qr.ErrSheets},
		"one needed":       {[]string{set + "\x01\x02\x01" + long}, qr.ErrSheets},
		"number zero":      {[]string{set + "\x02\x02\x00" + long, set + "\x02\x02\x01" + long}, qr.ErrSheets},
		"same number":      {[]string{set + "\x02\x02\x01" + long, set + "\x02\x02\x01" + long + "y"}, qr.ErrSheets},
		"other size":       {[]string{set + "\x02\x02\x01" + long, set + "\x02\x02\x02" + long + "y"}, qr.ErrSheets},
		"other number due": {[]string{set + "\x02\x02\x01" + long, set + "\x03\x02\x02" + long}, qr.ErrSheets},
		"wrong":            {[]string{set + "\x02\x02\x01" + long, set + "\x02\x02\x02" + long}, qr.ErrSheets},
		"no key":           {[]string{set + "\x02\x02\x01" + long[:32], set + "\x02\x02\x02" + long[:32]}, qr.ErrDamaged},
	} {
		var text string
		for _, data := range test.texts {
			text += sheet([]byte(data))
		}

		if got, err := qr.JoinShares(text); got != nil || !errors.Is(err, test.want) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

// TestWrongSheet has a sheet that somebody made to fit the others, with a share that is not right.
func TestWrongSheet(t *testing.T) {
	key := []byte("a private key")
	sheets := shares(t, key, 5, 3)
	encoding := base32.StdEncoding.WithPadding(base32.NoPadding)

	data, err := encoding.DecodeString(strings.Split(sheets[1][0], ":")[4])
	if err != nil {
		t.Fatal(err)
	}

	data[len(data)-1] ^= 1
	wrong := []string{sheet(data)}

	for name, test := range map[string]struct{ text, want string }{
		"to spare":    {joined(sheets[0], wrong, sheets[2], sheets[4]), "sheet 2 is wrong, so leave it out"},
		"just enough": {joined(sheets[0], wrong, sheets[2]), "at least one of them is wrong"},
	} {
		if got, err := qr.JoinShares(test.text); got != nil || !errors.Is(err, qr.ErrSheets) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func FuzzJoinShares(f *testing.F) {
	f.Add([]byte("ssssssssssssssss\x02\x02\x01data"), []byte("ssssssssssssssss\x02\x02\x02data"))

	f.Fuzz(func(t *testing.T, one, two []byte) {
		if len(one) == 0 || len(two) == 0 || len(one) > 600 || len(two) > 600 {
			return
		}

		if key, err := qr.JoinShares(sheet(one) + sheet(two)); err == nil {
			t.Errorf("it made a key: %q", key)
		}
	})
}

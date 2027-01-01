package shamir

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

// TestField compares the arithmetic with examples from the AES standard, and checks every inverse.
func TestField(t *testing.T) {
	for _, test := range [][3]byte{{0x57, 0x83, 0xc1}, {0x57, 0x13, 0xfe}, {0x57, 0x02, 0xae}, {0, 9, 0}, {1, 9, 9}} {
		if got := multiply(test[0], test[1]); got != test[2] {
			t.Errorf("%x * %x: got %x", test[0], test[1], got)
		}
	}

	for a := 1; a < 256; a++ {
		if got := multiply(byte(a), invert(byte(a))); got != 1 {
			t.Errorf("%x: its inverse gives %x", a, got)
		}
	}
}

// TestEveryChoice tries every set of shares, of every size, for up to 6 shares.
func TestEveryChoice(t *testing.T) {
	secret := make([]byte, 64)
	_, _ = rand.Read(secret)

	for total := 2; total <= 6; total++ {
		for needed := 2; needed <= total; needed++ {
			shares, err := Split(secret, total, needed)
			if err != nil {
				t.Fatal(err)
			}

			for set := range 1 << total {
				var chosen []Share

				for i, share := range shares {
					if set>>i&1 == 1 {
						chosen = append(chosen, share)
					}
				}

				if len(chosen) < 2 {
					continue
				}

				got, err := Join(chosen)
				if err != nil {
					t.Fatal(err)
				}

				if enough := len(chosen) >= needed; bytes.Equal(got, secret) != enough {
					t.Errorf("%d of %d, set %b: right is %t", needed, total, set, !enough)
				}
			}
		}
	}
}

func TestMostShares(t *testing.T) {
	shares, err := Split([]byte("secret"), Max, Max)
	if err != nil {
		t.Fatal(err)
	}

	if got, err := Join(shares); err != nil || string(got) != "secret" {
		t.Errorf("got %q, %v", got, err)
	}
}

// TestSharesSayNothing checks that one share of two has every value equally often, whatever the secret is.
func TestSharesSayNothing(t *testing.T) {
	const each = 1000

	for _, value := range []byte{0, 1, 255} {
		shares, err := Split(bytes.Repeat([]byte{value}, 256*each), 2, 2)
		if err != nil {
			t.Fatal(err)
		}

		for _, share := range shares {
			var count [256]int
			for _, next := range share.Data {
				count[next]++
			}

			// The sum has an average of 255 and a standard deviation of 23, so 500 does not happen by chance.
			sum := 0.0
			for _, found := range count {
				sum += float64((found-each)*(found-each)) / each
			}

			if sum > 500 {
				t.Errorf("secret %d, share %d: the values are not even: %.0f", value, share.Number, sum)
			}
		}
	}
}

// TestOtherProgram joins shares that a separate program made, with another way to do the arithmetic.
func TestOtherProgram(t *testing.T) {
	var shares []Share

	for number, text := range map[byte]string{2: "3fcfe177f97a556ea2c85c9f4032", 5: "b76cc7d9957ae85406b5cf2f469f", 200: "032e358aca2086cf3723d4499f7b"} {
		data, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}

		shares = append(shares, Share{Number: number, Data: data})
	}

	if got, err := Join(shares); err != nil || string(got) != "A known secret" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestWrongShares(t *testing.T) {
	for _, numbers := range [][2]int{{1, 1}, {3, 1}, {2, 3}, {256, 2}, {0, 0}} {
		if _, err := Split([]byte("x"), numbers[0], numbers[1]); !errors.Is(err, ErrShares) {
			t.Errorf("%v: got %v", numbers, err)
		}
	}

	if _, err := Split(nil, 3, 2); !errors.Is(err, ErrShares) {
		t.Errorf("no secret: got %v", err)
	}

	for name, shares := range map[string][]Share{
		"none":      nil,
		"one":       {{1, []byte("a")}},
		"twice":     {{1, []byte("a")}, {1, []byte("b")}},
		"zero":      {{0, []byte("a")}, {1, []byte("b")}},
		"different": {{1, []byte("a")}, {2, []byte("bc")}},
		"empty":     {{1, nil}, {2, nil}},
	} {
		if _, err := Join(shares); !errors.Is(err, ErrShares) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

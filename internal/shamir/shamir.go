// Package shamir divides a secret into shares, so that some number of them rebuild it, and fewer say
// nothing about it. This is the method that Adi Shamir published in 1979, over the field of 256 elements
// that AES uses.
//
// Every byte of the secret is the constant term of a polynomial of its own. The other coefficients are
// random. A share has the value of each polynomial at the number of the share.
//
// The result of [Join] is wrong, without an error, if a share is wrong. The caller has to check it.
package shamir

import (
	"crypto/rand"
	"errors"
)

// Max is the most shares that there can be, because the number of a share is a byte that is not zero.
const Max = 255

// ErrShares reports numbers of shares that make no sense, or shares that cannot be of one secret.
var ErrShares = errors.New("these shares cannot be used together")

// Share is one of the shares of a secret.
type Share struct {
	Number byte // from 1
	Data   []byte
}

// Split divides a secret into shares. Any of them, as many as needed, rebuild it.
func Split(secret []byte, shares, needed int) ([]Share, error) {
	if needed < 2 || needed > shares || shares > Max || len(secret) == 0 {
		return nil, ErrShares
	}

	// Every coefficient has to be able to have any value, zero included. Without that, too few shares
	// would rule out some secrets.
	random := make([]byte, len(secret)*(needed-1))
	_, _ = rand.Read(random) // never fails

	defer clear(random)

	result := make([]Share, shares)

	for i := range result {
		number := byte(i + 1)
		data := make([]byte, len(secret))

		for power := needed - 2; power >= 0; power-- {
			for at := range data {
				data[at] = multiply(data[at], number) ^ random[power*len(secret)+at]
			}
		}

		for at := range data {
			data[at] = multiply(data[at], number) ^ secret[at]
		}

		result[i] = Share{Number: number, Data: data}
	}

	return result, nil
}

// Join rebuilds a secret from as many shares as it needs. With fewer, the result is a random one.
func Join(shares []Share) ([]byte, error) {
	if len(shares) < 2 || len(shares) > Max {
		return nil, ErrShares
	}

	seen := [Max + 1]bool{}
	secret := make([]byte, len(shares[0].Data))

	for i, share := range shares {
		if share.Number == 0 || seen[share.Number] || len(share.Data) != len(secret) || len(secret) == 0 {
			return nil, ErrShares
		}

		seen[share.Number] = true

		// The value at zero of the polynomial that is 1 at this share, and 0 at the others. In this
		// field, adding and subtracting are the same.
		weight := byte(1)

		for j, other := range shares {
			if i != j {
				weight = multiply(weight, multiply(other.Number, invert(other.Number^share.Number)))
			}
		}

		for at := range secret {
			secret[at] ^= multiply(share.Data[at], weight)
		}
	}

	return secret, nil
}

// multiply works in the field of AES. It takes the same time for all values, and uses no table, so its
// timing says nothing about a secret.
func multiply(a, b byte) (product byte) {
	for range 8 {
		product ^= -(b & 1) & a
		a = a<<1 ^ -(a>>7)&0x1b
		b >>= 1
	}

	return product
}

// invert returns the value that gives 1 when multiplied with this one, which is its power of 254.
func invert(a byte) byte {
	result := byte(1)

	for range 7 {
		a = multiply(a, a)
		result = multiply(result, a)
	}

	return result
}

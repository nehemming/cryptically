package qr

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/nehemming/cryptically/internal/shamir"
)

var (
	// ErrShare reports codes of a private key, for which [JoinShares] is needed.
	ErrShare = errors.New("these are codes of a private key that was split into sheets")
	// ErrNotShare reports codes of a file where those of a private key are needed.
	ErrNotShare = errors.New("these are codes of a file, and not of a private key")
	// ErrTooFew reports fewer sheets than the key needs.
	ErrTooFew = errors.New("more sheets are needed")
	// ErrSheets reports sheets that do not make a key, or numbers of sheets that are not possible.
	ErrSheets = errors.New("these sheets cannot be used together")
)

// MaxShares is the most sheets that a key can be split into.
const MaxShares = shamir.Max

// A share has this before its data. The random name of the set shows which shares belong together.
//
//	set 16 | shares needed 1 | shares in all 1 | number of this share 1
const (
	setSize         = 16
	shareHeaderSize = setSize + 3
)

// SplitShares divides a private key into shares, and returns the texts of the codes for each of them.
// Any of the shares, as many as needed, rebuild it. Fewer say nothing about it except its size.
func SplitShares(key []byte, shares, needed int) ([][]string, error) {
	if len(key) > MaxSize-shareHeaderSize-sha256.Size {
		return nil, ErrTooLarge
	}

	impossible := fmt.Errorf("%w: from 2 to %d can be needed, and that is at most the number of sheets", ErrSheets, MaxShares)

	// Each number has one byte in the header.
	if len(key) == 0 || shares > MaxShares || needed > MaxShares {
		return nil, impossible
	}

	// The checksum shows whether the right key comes back. It is divided too, so that no share has it.
	sum := sha256.Sum256(key)
	secret := bytes.Join([][]byte{sum[:], key}, nil)

	defer clear(secret)

	divided, err := shamir.Split(secret, shares, needed)
	if err != nil {
		return nil, impossible
	}

	header := make([]byte, setSize, shareHeaderSize)
	_, _ = rand.Read(header)                            // never fails
	header = append(header, byte(needed), byte(shares)) //nolint:gosec // at most MaxShares

	texts := make([][]string, len(divided))

	for i, share := range divided {
		if texts[i], err = split(kindShare, bytes.Join([][]byte{header, {share.Number}, share.Data}, nil)); err != nil {
			return nil, err
		}
	}

	return texts, nil
}

// JoinShares returns the private key that codes from [SplitShares] have the shares of. The text can have
// them in any order, more than once, and with anything in between.
func JoinShares(text string) ([]byte, error) {
	found, err := collect(text)
	if err != nil {
		return nil, err
	}

	var (
		header  []byte
		shares  []shamir.Share
		partial error
	)

	for _, next := range found {
		if next.kind != kindShare {
			return nil, ErrNotShare
		}

		data, err := next.join()
		if errors.Is(err, ErrMissing) {
			partial = err // the other sheets can be enough

			continue
		} else if err != nil {
			return nil, err
		}

		if len(data) <= shareHeaderSize {
			return nil, ErrDamaged
		}

		if header == nil {
			header = data[:shareHeaderSize-1]
		}

		if !bytes.Equal(header, data[:shareHeaderSize-1]) {
			return nil, fmt.Errorf("%w: they are from different keys, or from a key that was split twice", ErrSheets)
		}

		shares = append(shares, shamir.Share{Number: data[shareHeaderSize-1], Data: data[shareHeaderSize:]})
	}

	if header == nil {
		return nil, partial
	}

	return combine(shares, int(header[setSize]), partial)
}

func combine(shares []shamir.Share, needed int, partial error) ([]byte, error) {
	if len(shares) < needed {
		err := fmt.Errorf("%w: %d are needed, and %d of these are complete", ErrTooFew, needed, len(shares))
		if partial != nil {
			err = fmt.Errorf("%w (on another, %w)", err, partial)
		}

		return nil, err
	}

	// All of them are used, so that each one is checked.
	key, err := solve(shares)
	if !errors.Is(err, errWrong) {
		return key, err
	}

	// With a sheet to spare, it is possible to say which one is wrong, if there is only one.
	for i := range shares {
		others := slices.Delete(slices.Clone(shares), i, i+1)
		if len(others) < needed {
			break
		}

		if _, failed := solve(others); failed == nil {
			return nil, fmt.Errorf("%w: sheet %d is wrong, so leave it out", ErrSheets, shares[i].Number)
		}
	}

	return nil, err
}

var errWrong = fmt.Errorf("%w: at least one of them is wrong", ErrSheets)

// solve returns the key from shares, if its checksum is right.
func solve(shares []shamir.Share) ([]byte, error) {
	secret, err := shamir.Join(shares)
	if err != nil {
		return nil, ErrSheets
	}

	defer clear(secret)

	if len(secret) <= sha256.Size {
		return nil, ErrDamaged
	}

	if sum := sha256.Sum256(secret[sha256.Size:]); !bytes.Equal(sum[:], secret[:sha256.Size]) {
		return nil, errWrong
	}

	return bytes.Clone(secret[sha256.Size:]), nil
}

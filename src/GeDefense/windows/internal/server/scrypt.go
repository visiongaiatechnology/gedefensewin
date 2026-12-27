// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package server

// Zero-dependency RFC 7914 scrypt derived from VGT GeDefense Linux's
// control/internal/releasekey/scrypt.go (stdlib only).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	scryptBlockWords     = 16
	scryptBlockBytes     = 64
	maxScryptMemoryBytes = 64 << 20
)

var (
	errScryptParams = errors.New("operator password: invalid scrypt parameters")
)

func scryptKey(password, salt []byte, n, r, p, keyLen int) ([]byte, error) {
	if n <= 1 || n&(n-1) != 0 || r <= 0 || p <= 0 || keyLen <= 0 || keyLen > 128 {
		return nil, errScryptParams
	}
	blockBytes, err := scryptCheckedProduct(128, r)
	if err != nil {
		return nil, err
	}
	totalBytes, err := scryptCheckedProduct(blockBytes, p)
	if err != nil {
		return nil, err
	}
	romBytes, err := scryptCheckedProduct(n*r, 128)
	if err != nil || romBytes > maxScryptMemoryBytes {
		return nil, errScryptParams
	}
	initial := pbkdf2SHA256(password, salt, 1, totalBytes)
	mixed := make([]byte, totalBytes)
	for index := 0; index < p; index++ {
		copy(mixed[index*blockBytes:(index+1)*blockBytes], initial[index*blockBytes:(index+1)*blockBytes])
		if err := scryptSMix(mixed[index*blockBytes:(index+1)*blockBytes], r, n); err != nil {
			clear(initial)
			clear(mixed)
			return nil, err
		}
	}
	derived := pbkdf2SHA256(password, mixed, 1, keyLen)
	clear(initial)
	clear(mixed)
	return derived, nil
}

func scryptSMix(block []byte, r, n int) error {
	blockBytes, err := scryptCheckedProduct(128, r)
	if err != nil || len(block) != blockBytes {
		return errScryptParams
	}
	v := make([]byte, n*blockBytes)
	x := make([]byte, blockBytes)
	copy(x, block)
	for index := 0; index < n; index++ {
		copy(v[index*blockBytes:(index+1)*blockBytes], x)
		if err := scryptBlockMix(x, r); err != nil {
			return err
		}
	}
	for index := 0; index < n; index++ {
		j := int(scryptIntegerify(x, r) % uint64(n))
		offset := j * blockBytes
		for word := 0; word < blockBytes; word++ {
			x[word] ^= v[offset+word]
		}
		if err := scryptBlockMix(x, r); err != nil {
			return err
		}
	}
	copy(block, x)
	return nil
}

func scryptBlockMix(block []byte, r int) error {
	blockBytes, err := scryptCheckedProduct(128, r)
	if err != nil || len(block) != blockBytes {
		return errScryptParams
	}
	var x [scryptBlockWords]uint32
	y := make([]byte, blockBytes)
	for index := 0; index < scryptBlockWords; index++ {
		x[index] = binary.LittleEndian.Uint32(block[(2*r-1)*scryptBlockBytes+index*4:])
	}
	for index := 0; index < 2*r; index++ {
		offset := index * scryptBlockBytes
		for word := 0; word < scryptBlockWords; word++ {
			x[word] ^= binary.LittleEndian.Uint32(block[offset+word*4:])
		}
		scryptSalsa208(&x)
		destination := ((index / 2) + (index&1)*r) * scryptBlockBytes
		for word := 0; word < scryptBlockWords; word++ {
			binary.LittleEndian.PutUint32(y[destination+word*4:], x[word])
		}
	}
	copy(block, y)
	return nil
}

func scryptIntegerify(block []byte, r int) uint64 {
	return binary.LittleEndian.Uint64(block[(2*r-1)*scryptBlockBytes:])
}

func scryptSalsa208(block *[scryptBlockWords]uint32) {
	x := *block
	for round := 0; round < 8; round += 2 {
		x[4] ^= bits.RotateLeft32(x[0]+x[12], 7)
		x[8] ^= bits.RotateLeft32(x[4]+x[0], 9)
		x[12] ^= bits.RotateLeft32(x[8]+x[4], 13)
		x[0] ^= bits.RotateLeft32(x[12]+x[8], 18)
		x[9] ^= bits.RotateLeft32(x[5]+x[1], 7)
		x[13] ^= bits.RotateLeft32(x[9]+x[5], 9)
		x[1] ^= bits.RotateLeft32(x[13]+x[9], 13)
		x[5] ^= bits.RotateLeft32(x[1]+x[13], 18)
		x[14] ^= bits.RotateLeft32(x[10]+x[6], 7)
		x[2] ^= bits.RotateLeft32(x[14]+x[10], 9)
		x[6] ^= bits.RotateLeft32(x[2]+x[14], 13)
		x[10] ^= bits.RotateLeft32(x[6]+x[2], 18)
		x[3] ^= bits.RotateLeft32(x[15]+x[11], 7)
		x[7] ^= bits.RotateLeft32(x[3]+x[15], 9)
		x[11] ^= bits.RotateLeft32(x[7]+x[3], 13)
		x[15] ^= bits.RotateLeft32(x[11]+x[7], 18)
		x[1] ^= bits.RotateLeft32(x[0]+x[3], 7)
		x[2] ^= bits.RotateLeft32(x[1]+x[0], 9)
		x[3] ^= bits.RotateLeft32(x[2]+x[1], 13)
		x[0] ^= bits.RotateLeft32(x[3]+x[2], 18)
		x[6] ^= bits.RotateLeft32(x[5]+x[4], 7)
		x[7] ^= bits.RotateLeft32(x[6]+x[5], 9)
		x[4] ^= bits.RotateLeft32(x[7]+x[6], 13)
		x[5] ^= bits.RotateLeft32(x[4]+x[7], 18)
		x[11] ^= bits.RotateLeft32(x[10]+x[9], 7)
		x[8] ^= bits.RotateLeft32(x[11]+x[10], 9)
		x[9] ^= bits.RotateLeft32(x[8]+x[11], 13)
		x[10] ^= bits.RotateLeft32(x[9]+x[8], 18)
		x[12] ^= bits.RotateLeft32(x[15]+x[14], 7)
		x[13] ^= bits.RotateLeft32(x[12]+x[15], 9)
		x[14] ^= bits.RotateLeft32(x[13]+x[12], 13)
		x[15] ^= bits.RotateLeft32(x[14]+x[13], 18)
	}
	for index := 0; index < scryptBlockWords; index++ {
		block[index] += x[index]
	}
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	const hashLen = sha256.Size
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	var buffer [4]byte
	for block := 1; block <= blocks; block++ {
		binary.BigEndian.PutUint32(buffer[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(buffer[:])
		u := mac.Sum(nil)
		result := append([]byte(nil), u...)
		for iteration := 1; iteration < iterations; iteration++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for index := range result {
				result[index] ^= u[index]
			}
		}
		out = append(out, result...)
	}
	return out[:keyLen]
}

func scryptCheckedProduct(left, right int) (int, error) {
	if left <= 0 || right <= 0 || left > (1<<62)/right {
		return 0, errScryptParams
	}
	return left * right, nil
}

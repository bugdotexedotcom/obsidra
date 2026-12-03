package mobileanalysis

import (
	"encoding/binary"
	"strings"
)

const hermesMagic uint64 = 0x1f1903c103bc1fc6

// IsHermesBytecode reports whether raw begins with the Hermes HBC file magic.
func IsHermesBytecode(raw []byte) bool {
	if len(raw) < 128 {
		return false
	}
	return binary.LittleEndian.Uint64(raw[:8]) == hermesMagic
}

// ExtractHermesStrings parses the Hermes Bytecode (HBC v74–v99+) string table
// directly without regexing raw binary storage, returning every clean ASCII/UTF-8
// string without adjacent packed strings glued together.
func ExtractHermesStrings(raw []byte) ([]string, uint32, bool) {
	if !IsHermesBytecode(raw) {
		return nil, 0, false
	}
	version := binary.LittleEndian.Uint32(raw[8:12])
	// BytecodeFileHeader offsets from byte 32 (after magic 8B + version 4B + sourceHash 20B):
	//   32: fileLength, 36: globalCodeIndex, 40: functionCount,
	//   44: stringKindCount, 48: identifierCount, 52: stringCount,
	//   56: overflowStringCount, 60: stringStorageSize
	funcCount := uint64(binary.LittleEndian.Uint32(raw[40:44]))
	kindCount := uint64(binary.LittleEndian.Uint32(raw[44:48]))
	idCount := uint64(binary.LittleEndian.Uint32(raw[48:52]))
	strCount := uint64(binary.LittleEndian.Uint32(raw[52:56]))
	ovfCount := uint64(binary.LittleEndian.Uint32(raw[56:60]))
	strStorageSize := uint64(binary.LittleEndian.Uint32(raw[60:64]))

	if strCount == 0 || strCount > 2_000_000 || strStorageSize == 0 || strStorageSize > uint64(len(raw)) {
		return nil, version, false
	}
	align4 := func(v uint64) uint64 { return (v + 3) &^ 3 }

	// Header size varies slightly across HBC versions (128B in v89–v96+, 124/120/116/112 in older).
	// Probe candidate header sizes and validate by checking printable ASCII ratio of the first 20 strings.
	var smallOff, ovfOff, storOff uint64
	matched := false
	for _, hdrSize := range []uint64{128, 124, 120, 116, 112, 132, 136} {
		off := hdrSize
		off = align4(off + funcCount*16)
		off = align4(off + kindCount*4)
		off = align4(off + idCount*4)
		sOff := off
		off = align4(off + strCount*4)
		oOff := off
		off = align4(off + ovfCount*8)
		stOff := off
		if stOff+strStorageSize > uint64(len(raw)) {
			continue
		}
		printable := 0
		checked := 0
		for i := uint64(0); i < strCount && i < 30; i++ {
			s, ok := decodeHermesString(raw, sOff, oOff, ovfCount, stOff, strStorageSize, i)
			if !ok {
				continue
			}
			checked++
			if len(s) >= 2 && isPrintableASCII(s) {
				printable++
			}
		}
		if checked >= 5 && printable*2 >= checked {
			smallOff, ovfOff, storOff = sOff, oOff, stOff
			matched = true
			break
		}
	}
	if !matched {
		return nil, version, false
	}

	out := make([]string, 0, min(int(strCount), 65536))
	for i := uint64(0); i < strCount; i++ {
		s, ok := decodeHermesString(raw, smallOff, ovfOff, ovfCount, storOff, strStorageSize, i)
		if !ok || len(s) == 0 {
			continue
		}
		out = append(out, s)
	}
	return out, version, true
}

func decodeHermesString(raw []byte, smallOff, ovfOff, ovfCount, storOff, strStorageSize, idx uint64) (string, bool) {
	pos := smallOff + idx*4
	if pos+4 > uint64(len(raw)) {
		return "", false
	}
	entry := binary.LittleEndian.Uint32(raw[pos : pos+4])
	isUTF16 := (entry & 1) != 0
	sOff := uint64((entry >> 1) & ((1 << 23) - 1))
	sLen := uint64((entry >> 24) & 0xff)
	if sLen == 255 {
		ovfIdx := sOff
		if ovfIdx >= ovfCount || ovfOff+ovfIdx*8+8 > uint64(len(raw)) {
			return "", false
		}
		sOff = uint64(binary.LittleEndian.Uint32(raw[ovfOff+ovfIdx*8 : ovfOff+ovfIdx*8+4]))
		sLen = uint64(binary.LittleEndian.Uint32(raw[ovfOff+ovfIdx*8+4 : ovfOff+ovfIdx*8+8]))
	}
	if isUTF16 || sLen == 0 || sLen > 4096 {
		return "", false
	}
	if sOff+sLen > strStorageSize || storOff+sOff+sLen > uint64(len(raw)) {
		return "", false
	}
	return strings.TrimSpace(string(raw[storOff+sOff : storOff+sOff+sLen])), true
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

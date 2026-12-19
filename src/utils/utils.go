package utils

import (
	"encoding/binary"
	"strconv"
	"time"
)

func MakeTimestamp() int64 {
	return time.Now().UnixMilli()
}

func IntToBytes(n int) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(int64(n)))
	return buf[:]
}

func Int64ToString(input int64) string {
	return strconv.FormatInt(input, 10)
}

func StringToInt(input string) (int, error) {
	return strconv.Atoi(input)
}

func IntToString(input int) string {
	return strconv.Itoa(input)
}

func StringToInt64(input string) (int64, error) {
	return strconv.ParseInt(input, 10, 64)
}

func Int64ToInt(input int64) (int, error) {
	return int(input), nil
}

func CopyIntSlice(src []int) []int {
	if src == nil {
		return nil
	}
	cp := make([]int, len(src))
	copy(cp, src)
	return cp
}

func CopyBytes(src []byte) []byte {
	if src == nil {
		return nil
	}
	cp := make([]byte, len(src))
	copy(cp, src)
	return cp
}

package aead

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	rand3 "crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/antireplay"
)

var (
	ErrNotFound     = errors.New("user do not exist")
	ErrNeagtiveTime = errors.New("timestamp is negative")
	ErrInvalidTime  = errors.New("invalid timestamp, perhaps unsynchronized time")
	ErrReplay       = errors.New("replayed request")
)

// TimeToleranceSecond bounds how far a VMess client's AuthID timestamp may differ from
// the server clock, in seconds. A value <= 0 disables the check entirely, letting devices
// with an unsynchronized clock connect (upstream default is 120). The AuthID's CRC still
// proves it belongs to the user, and replays remain bounded by the filter in Match and by
// the VMess server's per-session history. Override via XRAY_VMESS_TIME_TOLERANCE.
var TimeToleranceSecond int64 = 0

func init() {
	if v := os.Getenv("XRAY_VMESS_TIME_TOLERANCE"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			TimeToleranceSecond = n
		}
	}
}

func CreateAuthID(cmdKey []byte, time int64) [16]byte {
	buf := bytes.NewBuffer(nil)
	common.Must(binary.Write(buf, binary.BigEndian, time))
	var zero uint32
	common.Must2(io.CopyN(buf, rand3.Reader, 4))
	zero = crc32.ChecksumIEEE(buf.Bytes())
	common.Must(binary.Write(buf, binary.BigEndian, zero))
	aesBlock := NewCipherFromKey(cmdKey)
	if buf.Len() != 16 {
		panic("Size unexpected")
	}
	var result [16]byte
	aesBlock.Encrypt(result[:], buf.Bytes())
	return result
}

func NewCipherFromKey(cmdKey []byte) cipher.Block {
	aesBlock, err := aes.NewCipher(KDF16(cmdKey, KDFSaltConstAuthIDEncryptionKey))
	if err != nil {
		panic(err)
	}
	return aesBlock
}

type AuthIDDecoder struct {
	s cipher.Block
}

func NewAuthIDDecoder(cmdKey []byte) *AuthIDDecoder {
	return &AuthIDDecoder{NewCipherFromKey(cmdKey)}
}

func (aidd *AuthIDDecoder) Decode(data [16]byte) (int64, uint32, int32, []byte) {
	aidd.s.Decrypt(data[:], data[:])
	// Layout of the decrypted block: int64 time | int32 rand | uint32 crc, all big-endian.
	// Read the three fields directly: Match calls Decode once per user per handshake, and
	// the reflection-based binary.Read below was a large share of that cost. Same values.
	// var t int64
	// var zero uint32
	// var rand int32
	// reader := bytes.NewReader(data[:])
	// common.Must(binary.Read(reader, binary.BigEndian, &t))
	// common.Must(binary.Read(reader, binary.BigEndian, &rand))
	// common.Must(binary.Read(reader, binary.BigEndian, &zero))
	t := int64(binary.BigEndian.Uint64(data[0:8]))
	rand := int32(binary.BigEndian.Uint32(data[8:12]))
	zero := binary.BigEndian.Uint32(data[12:16])
	return t, zero, rand, data[:]
}

func NewAuthIDDecoderHolder() *AuthIDDecoderHolder {
	return &AuthIDDecoderHolder{make(map[string]*AuthIDDecoderItem), antireplay.NewMapFilter[[16]byte](120)}
}

type AuthIDDecoderHolder struct {
	decoders map[string]*AuthIDDecoderItem
	filter   *antireplay.ReplayFilter[[16]byte]
}

type AuthIDDecoderItem struct {
	dec    *AuthIDDecoder
	ticket interface{}
}

func NewAuthIDDecoderItem(key [16]byte, ticket interface{}) *AuthIDDecoderItem {
	return &AuthIDDecoderItem{
		dec:    NewAuthIDDecoder(key[:]),
		ticket: ticket,
	}
}

func (a *AuthIDDecoderHolder) AddUser(key [16]byte, ticket interface{}) {
	a.decoders[string(key[:])] = NewAuthIDDecoderItem(key, ticket)
}

func (a *AuthIDDecoderHolder) RemoveUser(key [16]byte) {
	delete(a.decoders, string(key[:]))
}

func (a *AuthIDDecoderHolder) Match(authID [16]byte) (interface{}, error) {
	for _, v := range a.decoders {
		t, z, _, d := v.dec.Decode(authID)
		if z != crc32.ChecksumIEEE(d[:12]) {
			continue
		}

		if TimeToleranceSecond > 0 {
			if t < 0 {
				return nil, ErrNeagtiveTime
			}

			if math.Abs(math.Abs(float64(t))-float64(time.Now().Unix())) > float64(TimeToleranceSecond) {
				return nil, ErrInvalidTime
			}
		}

		if !a.filter.Check(authID) {
			return nil, ErrReplay
		}

		return v.ticket, nil
	}
	return nil, ErrNotFound
}

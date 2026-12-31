package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestBCJARM64RoundTrip 验证 ARM64 BCJ 编码后再解码能还原原文。
// 解码逻辑与编码对称（encoding=false），这里按 7-Zip/xz 的算法实现。
func arm64Decode(b []byte) {
	var ip uint32
	for i := 0; i+4 <= len(b); i, ip = i+4, ip+4 {
		v := binary.LittleEndian.Uint32(b[i:])
		if (v-0x94000000)&0xfc000000 == 0 {
			v -= ip >> 2
			v &= 0x03ffffff
			v |= 0x94000000
			binary.LittleEndian.PutUint32(b[i:], v)
			continue
		}
		v -= 0x90000000
		if v&0x9f000000 == 0 {
			const (
				flag = uint32(1) << (24 - 4)
				mask = uint32(1)<<24 - flag<<1
			)
			v += flag
			if v&mask > 0 {
				continue
			}
			z := v&0xffffffe0 | v>>26
			z -= (ip >> (12 - 3)) & ^uint32(7)
			v &= 0x1f
			v |= 0x90000000
			v |= z << 26
			v |= 0x00ffffe0 & ((z & (flag<<1 - 1)) - flag)
			binary.LittleEndian.PutUint32(b[i:], v)
		}
	}
}

func TestBCJARM64RoundTrip(t *testing.T) {
	// 构造混合指令流：BL / ADRP / 普通指令
	var buf bytes.Buffer
	for i := 0; i < 5000; i++ {
		switch i % 3 {
		case 0:
			binary.Write(&buf, binary.LittleEndian, uint32(0x94000000)|uint32(i&0x3ffffff))
		case 1:
			rd := uint32(i & 31)
			binary.Write(&buf, binary.LittleEndian, uint32(0x90000000)|(uint32(i&0x1fffff)<<5)|rd)
		default:
			binary.Write(&buf, binary.LittleEndian, uint32(0x12345678))
		}
	}
	orig := append([]byte(nil), buf.Bytes()...)
	var out bytes.Buffer
	w := newBCJARM64Writer(&out)
	if _, err := w.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	enc := append([]byte(nil), out.Bytes()...)
	if len(enc) != len(orig) {
		t.Fatalf("长度变化: %d -> %d", len(orig), len(enc))
	}
	arm64Decode(enc)
	if !bytes.Equal(enc, orig) {
		t.Fatal("ARM64 BCJ 编解码不互逆")
	}
}

// TestBCJARM64SplitWrite 验证分块写入（跨缓冲区）结果与一次性写入一致。
func TestBCJARM64SplitWrite(t *testing.T) {
	raw := make([]byte, 4096)
	for i := 0; i < len(raw); i += 4 {
		if i%12 == 0 {
			binary.LittleEndian.PutUint32(raw[i:], 0x94000000|uint32(i))
		} else if i%12 == 4 {
			binary.LittleEndian.PutUint32(raw[i:], 0x90000000|(uint32(i)<<5))
		} else {
			binary.LittleEndian.PutUint32(raw[i:], 0xdeadbeef)
		}
	}
	var one bytes.Buffer
	w1 := newBCJARM64Writer(&one)
	w1.Write(raw)
	w1.Close()

	var many bytes.Buffer
	w2 := newBCJARM64Writer(&many)
	for i := 0; i < len(raw); i += 7 { // 故意用非 4 字节对齐的块
		end := i + 7
		if end > len(raw) {
			end = len(raw)
		}
		if _, err := w2.Write(raw[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	w2.Close()

	if !bytes.Equal(one.Bytes(), many.Bytes()) {
		t.Fatal("分块写入结果与整块写入不一致")
	}
}

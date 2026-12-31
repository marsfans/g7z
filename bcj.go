package main

// x86 BCJ 过滤器编码器（7z coder 0x03030103）与 ARM64 BCJ 编码器
// （7z coder 0x0A）。
// 算法忠实移植 Igor Pavlov 的 Bra86.c（公共领域，2017-04-03 版），
// 只使用 encoding=true 分支；跨缓冲区状态经 mask 保留，与官方实现一致。
// ARM64 部分对应 7-Zip 的 BraA64.c / xz 的 arm64 filter。

import (
	"encoding/binary"
	"io"
)

func test86MSByte(b byte) bool { return (b+1)&0xFE == 0 }

// bcjWriter 是 BCJ 过滤器的公共接口：数据先经过滤器转换再送进 LZMA2。
type bcjWriter interface {
	io.Writer
	Close() error
}

type bcjX86Writer struct {
	w    io.Writer
	buf  []byte // 未处理数据（含跨块状态相关的尾部）
	mask uint32 // Bra86 的 *state & 7
	ip   uint32 // 流内位置（低 32 位）
}

func newBCJX86Writer(w io.Writer) *bcjX86Writer {
	return &bcjX86Writer{w: w}
}

// convert 对 buf[:size] 做 BCJ x86 转换，返回已处理字节数（其余留给下次）。
func (b *bcjX86Writer) convert(data []byte, size int) int {
	pos := 0
	mask := b.mask & 7
	if size < 5 {
		return 0
	}
	limitSize := size - 4
	ip := b.ip + 5
	for {
		p := pos
		for p < limitSize && (data[p]&0xFE) != 0xE8 {
			p++
		}
		d := p - pos
		pos = p
		if p >= limitSize {
			if d > 2 {
				b.mask = 0
			} else {
				b.mask = mask >> uint(d)
			}
			return pos
		}
		if d > 2 {
			mask = 0
		} else {
			mask >>= uint(d)
			if mask != 0 && (mask > 4 || mask == 3 || test86MSByte(data[p+int(mask>>1)+1])) {
				mask = (mask >> 1) | 4
				pos++
				continue
			}
		}
		if test86MSByte(data[p+4]) {
			v := uint32(data[p+4])<<24 | uint32(data[p+3])<<16 | uint32(data[p+2])<<8 | uint32(data[p+1])
			cur := ip + uint32(pos)
			pos += 5
			v += cur // encoding = true
			if mask != 0 {
				sh := (mask & 6) << 2
				if test86MSByte(byte(v >> sh)) {
					v ^= (uint32(0x100) << sh) - 1
					v += cur
				}
				mask = 0
			}
			data[p+1] = byte(v)
			data[p+2] = byte(v >> 8)
			data[p+3] = byte(v >> 16)
			data[p+4] = byte(0 - ((v >> 24) & 1))
		} else {
			mask = (mask >> 1) | 4
			pos++
		}
	}
}

func (b *bcjX86Writer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	n := b.convert(b.buf, len(b.buf))
	b.ip += uint32(n)
	if n > 0 {
		if _, err := b.w.Write(b.buf[:n]); err != nil {
			return 0, err
		}
		b.buf = append(b.buf[:0], b.buf[n:]...)
	}
	return len(p), nil
}

// Close 冲刷尾部：最后 <5 字节按官方实现不做转换，原样写出。
func (b *bcjX86Writer) Close() error {
	n := b.convert(b.buf, len(b.buf))
	b.ip += uint32(n)
	if _, err := b.w.Write(b.buf); err != nil {
		return err
	}
	b.buf = nil
	return nil
}

// ---------- ARM64 BCJ（7z coder 0x0A） ----------
//
// 移植自 7-Zip 的 BraA64.c（public domain）与 xz 的 arm64 filter：
// 对 BL（0x94000000 前缀）与 ADRP（0x90000000 前缀）指令的立即数做
// 位置相关的转换，使相邻跳转在字节分布上更规整，提升压缩率。
// 输入按 4 字节指令对齐，跨缓冲区保留不足一条指令的尾部。

type bcjARM64Writer struct {
	w   io.Writer
	buf []byte // 未够 4 字节的尾部
	ip  uint32 // 已处理字节数（流内位置）
}

func newBCJARM64Writer(w io.Writer) *bcjARM64Writer {
	return &bcjARM64Writer{w: w}
}

// convert 对 data[:limit] 中完整的 4 字节指令做 ARM64 BCJ 转换（编码方向），
// 返回已处理的字节数（4 的倍数）。
func (b *bcjARM64Writer) convert(data []byte, size int) int {
	limit := size &^ 3
	for i := 0; i < limit; i += 4 {
		ip := b.ip + uint32(i)
		v := binary.LittleEndian.Uint32(data[i:])
		// BL：立即数位于低 26 位
		if (v-0x94000000)&0xfc000000 == 0 {
			v += ip >> 2
			v &= 0x03ffffff
			v |= 0x94000000
			binary.LittleEndian.PutUint32(data[i:], v)
			continue
		}
		// ADRP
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
			z += (ip >> (12 - 3)) & ^uint32(7)
			v &= 0x1f
			v |= 0x90000000
			v |= z << 26
			v |= 0x00ffffe0 & ((z & (flag<<1 - 1)) - flag)
			binary.LittleEndian.PutUint32(data[i:], v)
		}
	}
	return limit
}

func (b *bcjARM64Writer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	n := b.convert(b.buf, len(b.buf))
	b.ip += uint32(n)
	if n > 0 {
		if _, err := b.w.Write(b.buf[:n]); err != nil {
			return 0, err
		}
		b.buf = append(b.buf[:0], b.buf[n:]...)
	}
	return len(p), nil
}

func (b *bcjARM64Writer) Close() error {
	// 不足 4 字节的尾部原样写出（与官方实现一致）
	if _, err := b.w.Write(b.buf); err != nil {
		return err
	}
	b.buf = nil
	return nil
}

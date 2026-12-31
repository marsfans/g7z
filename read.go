package main

import (
	"archive/tar"
	stdzip "archive/zip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"github.com/nwaples/rardecode/v2"
	"github.com/ulikunitz/xz"
	yzip "github.com/yeka/zip"
)

// Entry 归档中的一个条目
type Entry struct {
	Name      string
	Size      int64 // -1 表示未知
	Packed    int64 // -1 表示未知
	ModTime   time.Time
	Mode      fs.FileMode
	IsDir     bool
	Link      string
	HardLink  bool
	Encrypted bool
	CRC       uint32
	HasCRC    bool
}

// WalkFunc 对每个条目调用；open 只能在回调内调用一次
type WalkFunc func(e *Entry, open func() (io.ReadCloser, error)) error

var errNeedPassword = errors.New("需要密码")

func init() {
	// zip 内的 zstd(93) / xz(95) 方法
	yzip.RegisterDecompressor(93, func(r io.Reader) io.ReadCloser {
		d, err := zstd.NewReader(r)
		if err != nil {
			return io.NopCloser(errReader{err})
		}
		return d.IOReadCloser()
	})
	yzip.RegisterDecompressor(95, func(r io.Reader) io.ReadCloser {
		d, err := xz.NewReader(r)
		if err != nil {
			return io.NopCloser(errReader{err})
		}
		return io.NopCloser(d)
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func walkArchive(path string, fm *Format, password string, fn WalkFunc) error {
	switch {
	case fm.Name == "7z":
		return walk7z(path, password, fn)
	case fm.Name == "zip":
		return walkZip(path, password, fn)
	case fm.Name == "rar":
		return walkRar(path, password, fn)
	case fm.Name == "ar" || fm.Name == "deb":
		return walkAr(path, fn)
	case strings.HasPrefix(fm.Name, "cpio"):
		return walkCpio(path, fm.Codec, fn)
	case fm.Name == "iso":
		return walkISO(path, fn)
	case fm.Name == "cab":
		return walkCab(path, fn)
	case fm.Name == "wim":
		return walkWim(path, fn)
	case fm.Archive:
		return walkTar(path, fm.Codec, fn)
	default:
		return walkSingle(path, fm, fn)
	}
}

func walk7z(path, password string, fn WalkFunc) error {
	r, err := sevenzip.OpenReaderWithPassword(path, password)
	if err != nil {
		return wrapPwErr(err, password)
	}
	defer r.Close()
	for _, f := range r.File {
		info := f.FileInfo()
		e := &Entry{Name: f.Name, Size: int64(f.UncompressedSize), Packed: -1, ModTime: f.Modified, Mode: info.Mode(), IsDir: info.IsDir(), CRC: f.CRC32, HasCRC: f.CRC32 != 0}
		f := f
		if err := fn(e, func() (io.ReadCloser, error) { return f.Open() }); err != nil {
			return wrapPwErr(err, password)
		}
	}
	return nil
}

func wrapPwErr(err error, password string) error {
	if err == nil {
		return nil
	}
	if password == "" && isPwError(err) {
		return errNeedPassword
	}
	s := strings.ToLower(err.Error())
	if password == "" && (strings.Contains(s, "password") || strings.Contains(s, "encrypt")) {
		return errNeedPassword
	}
	if password != "" && (isPwError(err) || strings.Contains(s, "checksum") || strings.Contains(s, "password") || strings.Contains(s, "crc") || strings.Contains(s, "corrupt") || strings.Contains(s, "invalid") || strings.Contains(s, "authentication") || strings.Contains(s, "unexpected") || strings.Contains(s, "lzma")) {
		return fmt.Errorf("%w（密码可能错误）", err)
	}
	return err
}

func walkZip(path, password string, fn WalkFunc) error {
	r, err := yzip.OpenReader(path)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		info := f.FileInfo()
		e := &Entry{Name: f.Name, Size: int64(f.UncompressedSize64), Packed: int64(f.CompressedSize64), ModTime: f.ModTime(), Mode: info.Mode(), IsDir: info.IsDir(), Encrypted: f.IsEncrypted(), CRC: f.CRC32, HasCRC: true}
		f := f
		err := fn(e, func() (io.ReadCloser, error) {
			if f.IsEncrypted() {
				if password == "" {
					return nil, errNeedPassword
				}
				f.SetPassword(password)
			}
			return f.Open()
		})
		if err != nil {
			return wrapPwErr(err, password)
		}
	}
	return nil
}

// zipHeaderCRCs 一次性读取 zip 中所有条目的本地文件头 CRC，
// 返回 名称 -> CRC 的映射。官方 7-Zip 在测试时会同时校验中央目录
// 与本地文件头的一致性，yeka/zip 只使用中央目录的值，因此本地头
// 被篡改时无法发现。这里从数据偏移反向定位本地文件头取出其 CRC，
// 供完整性测试比对。本地头 CRC 为 0 表示未预写校验值（流式写入的
// 常见情况，由 data descriptor 承载），调用方应跳过比对。
func zipHeaderCRCs(path string) map[string]uint32 {
	out := map[string]uint32{}
	zr, err := stdzip.OpenReader(path)
	if err != nil {
		return out
	}
	defer zr.Close()
	raw, err := os.Open(path)
	if err != nil {
		return out
	}
	defer raw.Close()
	for _, f := range zr.File {
		off, err := f.DataOffset()
		if err != nil || off < 18 {
			continue
		}
		// 本地文件头: 签名(4) 版本(2) 标志(2) 方法(2) 时间(2) 日期(2) CRC(4)
		const (
			localHeaderCRCOffset = 14
			sigLen               = 4
		)
		// 从数据起点往回读一段，找最后一个 "PK\x03\x04" 作为本地头位置。
		// 本地头与数据之间不再有其他结构，因此最后一次出现即为正确位置。
		back := int64(1 << 16)
		if back > off {
			back = off
		}
		buf := make([]byte, back)
		if _, err := raw.ReadAt(buf, off-back); err != nil && err != io.EOF {
			continue
		}
		pos := -1
		for i := len(buf) - sigLen; i >= 0; i-- {
			if buf[i] == 'P' && buf[i+1] == 'K' && buf[i+2] == 0x03 && buf[i+3] == 0x04 {
				pos = i
				break
			}
		}
		if pos < 0 || pos+localHeaderCRCOffset+4 > len(buf) {
			continue
		}
		out[f.Name] = binary.LittleEndian.Uint32(buf[pos+localHeaderCRCOffset : pos+localHeaderCRCOffset+4])
	}
	return out
}

func walkRar(path, password string, fn WalkFunc) error {
	var opts []rardecode.Option
	if password != "" {
		opts = append(opts, rardecode.Password(password))
	}
	r, err := rardecode.OpenReader(path, opts...)
	if err != nil {
		return wrapPwErr(err, password)
	}
	defer r.Close()
	for {
		h, err := r.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return wrapPwErr(err, password)
		}
		e := &Entry{Name: h.Name, Size: h.UnPackedSize, Packed: h.PackedSize, ModTime: h.ModificationTime, Mode: h.Mode(), IsDir: h.IsDir, Encrypted: h.Encrypted}
		if h.UnKnownSize {
			e.Size = -1
		}
		if err := fn(e, func() (io.ReadCloser, error) { return io.NopCloser(r), nil }); err != nil {
			return wrapPwErr(err, password)
		}
	}
}

func walkTar(path, codec string, fn WalkFunc) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	rc, err := newDecompressor(codec, f)
	if err != nil {
		return err
	}
	defer rc.Close()
	tr := tar.NewReader(rc)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		info := h.FileInfo()
		e := &Entry{Name: h.Name, Size: h.Size, Packed: -1, ModTime: h.ModTime, Mode: info.Mode(), IsDir: h.Typeflag == tar.TypeDir}
		switch h.Typeflag {
		case tar.TypeSymlink:
			e.Link = h.Linkname
		case tar.TypeLink:
			e.Link = h.Linkname
			e.HardLink = true
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
		case tar.TypeXGlobalHeader:
			continue
		default:
			continue
		}
		if err := fn(e, func() (io.ReadCloser, error) { return io.NopCloser(tr), nil }); err != nil {
			return err
		}
	}
}

func walkSingle(path string, fm *Format, fn WalkFunc) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, _ := f.Stat()
	rc, err := newDecompressor(fm.Codec, f)
	if err != nil {
		return err
	}
	defer rc.Close()
	name := filepath.Base(path)
	for _, ext := range fm.Exts {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
			break
		}
	}
	mt := st.ModTime()
	if gz, ok := rc.(*gzip.Reader); ok {
		if gz.Name != "" {
			name = filepath.Base(gz.Name)
		}
		if !gz.ModTime.IsZero() {
			mt = gz.ModTime
		}
	}
	if name == "" {
		name = "data"
	}
	e := &Entry{Name: name, Size: -1, Packed: st.Size(), ModTime: mt, Mode: 0o644}
	return fn(e, func() (io.ReadCloser, error) { return io.NopCloser(rc), nil })
}

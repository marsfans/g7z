package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestZipMethodsRoundtrip 验证 zip 的 zstd / xz / store / deflate 方法
// 写出后能读回一致内容。
func TestZipMethodsRoundtrip(t *testing.T) {
	src := t.TempDir()
	content := bytes.Repeat([]byte("g7z zip method roundtrip test\n"), 200)
	if err := os.WriteFile(filepath.Join(src, "a.txt"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(src, "a.txt"))
	files := []*InputFile{{
		Name: "a.txt", Path: filepath.Join(src, "a.txt"),
		Size: st.Size(), ModTime: st.ModTime(), Mode: st.Mode(),
	}}
	fm, err := formatByName("zip")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"deflate", "zstd", "xz", "store"} {
		arc := filepath.Join(t.TempDir(), "out.zip")
		opt := AddOptions{Format: fm, Level: 5, ZipMethod: m}
		if err := createArchive(arc, files, opt, NewProgress("", 0)); err != nil {
			t.Fatalf("method %s: create: %v", m, err)
		}
		var got []byte
		err = walkArchive(arc, fm, "", func(e *Entry, open func() (io.ReadCloser, error)) error {
			rc, err := open()
			if err != nil {
				return err
			}
			defer rc.Close()
			got, err = io.ReadAll(rc)
			return err
		})
		if err != nil {
			t.Fatalf("method %s: walk: %v", m, err)
		}
		if !bytes.Equal(got, content) {
			t.Fatalf("method %s: 内容不一致", m)
		}
	}
}

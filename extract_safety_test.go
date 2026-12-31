package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"
)

// TestExtractSymlinkEscape 确保解压不会顺着归档里的符号链接写到输出目录外。
// 构造：sub -> 外部目录，随后是 sub/victim —— 若不拦截，victim 会被写到
// 输出目录之外（zip slip 的变体）。
func TestExtractSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("SAFE-ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}

	arc := filepath.Join(base, "attack.tar")
	f, err := os.Create(arc)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	// 条目 1：符号链接 sub -> outside
	if err := tw.WriteHeader(&tar.Header{
		Name:     "sub",
		Typeflag: tar.TypeSymlink,
		Linkname: outside,
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	// 条目 2：通过该链接写文件
	payload := []byte("ESCAPED")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "sub/victim.txt",
		Typeflag: tar.TypeReg,
		Size:     int64(len(payload)),
		Mode:     0o644,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	fm, err := formatByName("tar")
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(base, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	opt := &ExtractOptions{OutDir: outDir, Overwrite: "a"}
	prog := NewProgress("x", 0)
	st, err := runExtract(arc, fm, opt, prog)
	prog.Finish()
	if err != nil {
		t.Fatalf("runExtract: %v", err)
	}
	if st.Errors == 0 {
		t.Fatalf("期望拦截符号链接写入并记录错误，实际 st.Errors=0")
	}
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "SAFE-ORIGINAL" {
		t.Fatalf("victim 被改写为 %q —— 符号链接逃逸未被阻止", got)
	}
}

// TestExtractSymlinkNormal 确认正常的符号链接解压不受影响。
func TestExtractSymlinkNormal(t *testing.T) {
	base := t.TempDir()
	arc := filepath.Join(base, "ok.tar")
	f, err := os.Create(arc)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "real.txt",
		Typeflag: tar.TypeReg,
		Size:     2,
		Mode:     0o644,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     "link",
		Typeflag: tar.TypeSymlink,
		Linkname: "real.txt",
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	fm, err := formatByName("tar")
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(base, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	opt := &ExtractOptions{OutDir: outDir, Overwrite: "a"}
	prog := NewProgress("x", 0)
	st, err := runExtract(arc, fm, opt, prog)
	prog.Finish()
	if err != nil {
		t.Fatalf("runExtract: %v", err)
	}
	if st.Errors != 0 {
		t.Fatalf("正常链接不应报错，st.Errors=%d", st.Errors)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "link"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hi" {
		t.Fatalf("link 内容 = %q, want hi", data)
	}
}

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/riba2534/agy-rotate/deploy"
	"github.com/riba2534/agy-rotate/internal/fsutil"
	"os"
	"os/exec"
	"path/filepath"
)

// ---------------------------------------------------------------- shim

func shimDir() string       { return filepath.Join(homeDir(), ".local", "bin") }
func hakimiShimDir() string { return filepath.Join(homeDir(), ".local", "share", "agy-rotate", "bin") }

func cmdShim(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("用法：agy-rotate shim install [--hakimi] [--endpoint] [--aicode 地址] [--real 路径] [--dir 目录] [--force] | shim uninstall [--dir 目录] [--hakimi]")
	}
	fs := flag.NewFlagSet("shim", flag.ExitOnError)
	dir := fs.String("dir", "", "包装脚本所在目录（默认 ~/.local/bin，--hakimi 默认 ~/.local/share/agy-rotate/bin）")
	real := fs.String("real", "", "原版 agy 路径，默认从 PATH 里找")
	force := fs.Bool("force", false, "覆盖不是本工具生成的同名文件")
	hakimi := fs.Bool("hakimi", false, "哈基米兼容模式：独立目录安装、零 MITM endpoint、保护 logout")
	var endpoint bool
	var aicodeAddr string
	if args[0] == "install" {
		fs.BoolVar(&endpoint, "endpoint", false, "终端通过 CLOUD_CODE_URL 接入本机代理，无需信任 CA")
		fs.StringVar(&aicodeAddr, "aicode", "", "可选：显式启用 AICODE_ENDPOINT_URL 转发地址（须为本机回环地址）")
	}
	_ = fs.Parse(args[1:])
	targetDir := *dir
	if targetDir == "" {
		if *hakimi {
			targetDir = hakimiShimDir()
		} else {
			targetDir = shimDir()
		}
	}
	path := filepath.Join(targetDir, "agy")

	switch args[0] {
	case "uninstall":
		if !isOurShim(path) {
			return fmt.Errorf("%s 不是 agy-rotate 生成的包装脚本，未删除", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		fmt.Println("已删除", path)
		return nil
	case "install":
		return installShimWithOpts(ctx, path, *real, *force, endpoint, *hakimi, aicodeAddr)
	}
	return fmt.Errorf("未知操作 %q", args[0])
}

// 只在检查冲突时跟随软链。Homebrew 升级会更换链目标，脚本要保留原入口。
func shimRealAgy(path, real string) (string, error) {
	if real == "" {
		var err error
		if real, err = findRealAgy(filepath.Dir(path)); err != nil {
			return "", err
		}
	}
	// --force 可以替换独立的软链，但不能替换原版路径途经的任何一跳。
	dst, _ := os.Lstat(path)
	p := real
	for range 40 {
		src, err := os.Lstat(p)
		if filepath.Clean(path) == filepath.Clean(p) || (dst != nil && err == nil && os.SameFile(dst, src)) {
			return "", fmt.Errorf("包装脚本路径 %s 与原版 agy（%s）冲突，请用 --dir 指定其他目录", path, real)
		}
		if err != nil || src.Mode()&os.ModeSymlink == 0 {
			return real, nil
		}
		target, err := os.Readlink(p)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		p = target
	}
	return "", fmt.Errorf("原版 agy 的软链层数过多：%s", real)
}

func installShim(ctx context.Context, path, real string, force, endpoint bool) error {
	return installShimWithOpts(ctx, path, real, force, endpoint, false, "")
}

func installShimWithOpts(ctx context.Context, path, real string, force, endpoint, hakimi bool, aicodeAddr string) error {
	if aicodeAddr != "" {
		validated, err := validateLoopbackListenAddr(aicodeAddr, "--aicode")
		if err != nil {
			return err
		}
		aicodeAddr = validated
	}
	real, err := shimRealAgy(path, real)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil && !isOurShim(path) && !force {
		return fmt.Errorf("%s 已存在且不是 agy-rotate 生成的，加 --force 覆盖", path)
	}
	mode := "direct"
	if endpoint || hakimi {
		mode = deploy.TerminalModeEndpoint
	} else if err := checkCATrust(ctx, proxyAddr()); err == nil {
		mode = "proxy"
	}
	script, err := deploy.Shim(deploy.ShimParams{
		RealAgy: real, ProxyAddr: proxyAddr(), TerminalMode: mode,
		HakimiMode: hakimi, AICodeAddr: aicodeAddr,
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := fsutil.WriteFile(path, []byte(script), 0o755); err != nil {
		return err
	}
	fmt.Printf("已安装 %s（原版 agy：%s）\n", path, real)
	switch {
	case hakimi:
		fmt.Println("哈基米兼容模式：通过 CLOUD_CODE_URL 零 MITM 接入本机代理（已保护 agy logout，无需信任 CA）")
	case endpoint:
		fmt.Println("终端模式通过 CLOUD_CODE_URL 接入本机代理，无需信任 CA")
	case mode == "proxy":
		fmt.Println("终端模式和 ACP 模式都会走 agy-rotate 代理")
	default:
		fmt.Println("ACP 模式会走代理；终端模式需要先运行 agy-rotate ca trust（安装后会自动更新本脚本）")
	}
	if resolved, err := exec.LookPath("agy"); err == nil && resolved != path {
		fmt.Printf("注意：PATH 里的 agy 解析到 %s，请把 %s 放到 PATH 更前面\n", resolved, filepath.Dir(path))
	}
	return nil
}

// refreshShimMode 在 CA 信任状态变化后重写已安装的本机包装脚本。
func refreshShimMode(ctx context.Context) error {
	path := filepath.Join(shimDir(), "agy")
	sp, ok := readShim(path)
	if !ok || sp.RealAgy == "" || sp.RemoteMode || sp.HakimiMode || sp.TerminalMode == deploy.TerminalModeEndpoint {
		return nil
	}
	return installShim(ctx, path, sp.RealAgy, false, false)
}

// readShim 读取本工具生成的包装脚本；文件不存在或不是本工具生成的时 ok 为 false。
func readShim(path string) (deploy.ShimParams, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return deploy.ShimParams{}, false
	}
	return deploy.ParseShim(b)
}

func isOurShim(path string) bool {
	_, ok := readShim(path)
	return ok
}

// findRealAgy 在 PATH 里找原版 agy，跳过包装脚本所在目录和本工具生成的脚本。
func findRealAgy(skipDir string) (string, error) {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" || filepath.Clean(d) == filepath.Clean(skipDir) {
			continue
		}
		p := filepath.Join(d, "agy")
		st, err := os.Stat(p)
		if err != nil || st.IsDir() || st.Mode()&0o111 == 0 || isOurShim(p) {
			continue
		}
		return p, nil
	}
	return "", errors.New("PATH 里找不到原版 agy，用 --real 指定")
}

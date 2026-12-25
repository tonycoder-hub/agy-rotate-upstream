package main

import (
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/riba2534/agy-rotate/deploy"
	"github.com/riba2534/agy-rotate/internal/model"
)

// ---------------------------------------------------------------- doctor

func cmdDoctor(ctx context.Context, _ []string) error {
	failed := 0
	check := func(name string, err error, okText string) {
		if err != nil {
			failed++
			fmt.Printf("[失败] %s：%v\n", name, err)
			return
		}
		fmt.Printf("[正常] %s：%s\n", name, okText)
	}

	err := apiCall(ctx, http.MethodGet, "/healthz", nil, nil)
	check("看板", err, serverURL())

	check("代理", probeProxyHealth(ctx), proxyAddr())

	var st model.State
	if err := apiCall(ctx, http.MethodGet, "/api/state", nil, &st); err != nil {
		if strings.Contains(err.Error(), "HTTP 401") {
			fmt.Println("[提示] 账号：中心看板需要登录后才能读取账号池")
		} else {
			check("账号", err, "")
		}
	} else {
		active := countActive(st.Accounts)
		var e error
		if active == 0 {
			e = fmt.Errorf("共 %d 个账号，没有可用的", len(st.Accounts))
		}
		check("账号", e, fmt.Sprintf("可用 %d / 共 %d", active, len(st.Accounts)))
	}

	shim := filepath.Join(shimDir(), "agy")
	sp, installed := readShim(shim)
	if !installed {
		hShim := filepath.Join(hakimiShimDir(), "agy")
		if hsp, ok := readShim(hShim); ok {
			shim, sp, installed = hShim, hsp, true
		}
	}
	resolved, lerr := exec.LookPath("agy")
	// --dir / --hakimi 安装的 endpoint 也以 PATH 中实际生效的包装脚本为准。
	if lerr == nil && resolved != shim {
		if active, ok := readShim(resolved); ok && (active.TerminalMode == deploy.TerminalModeEndpoint || active.HakimiMode || sp.TerminalMode == deploy.TerminalModeEndpoint) {
			shim, sp, installed = resolved, active, true
		}
	}
	if sp.TerminalMode == deploy.TerminalModeEndpoint || sp.HakimiMode {
		fmt.Println("[提示] CA 信任：endpoint / 哈基米兼容模式无需检查")
	} else if err := checkCATrust(ctx, proxyAddr()); err != nil {
		fmt.Printf("[提示] CA 信任：未受信任（%v）。终端模式的 agy 不会走代理；运行 agy-rotate ca trust 修复。ACP 模式不受影响\n", err)
	} else {
		fmt.Println("[正常] CA 信任：通过代理访问 daily-cloudcode-pa 的 TLS 握手成功")
	}

	switch {
	case !installed:
		fmt.Printf("[提示] 包装脚本：未安装（agy-rotate shim install 或 agy-rotate shim install --hakimi）\n")
	case lerr != nil || resolved != shim:
		failed++
		fmt.Printf("[失败] 包装脚本：已安装在 %s，但 PATH 里的 agy 解析到 %q\n", shim, resolved)
	default:
		mode := "只有 ACP 模式走代理"
		switch {
		case sp.HakimiMode:
			mode = "哈基米兼容模式（零 MITM CLOUD_CODE_URL + logout 保护）"
		case sp.TerminalMode == deploy.TerminalModeEndpoint:
			mode = "终端模式通过 CLOUD_CODE_URL 接入，ACP 模式使用 --cloud_code_endpoint"
		case sp.TerminalMode == "proxy":
			mode = "终端模式和 ACP 模式都走代理"
		}
		fmt.Printf("[正常] 包装脚本：%s（原版 %s，%s）\n", shim, sp.RealAgy, mode)
	}
	if failed > 0 {
		return fmt.Errorf("%d 项检查失败", failed)
	}
	return nil
}

func probeProxyHealth(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+proxyAddr()+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := localHTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

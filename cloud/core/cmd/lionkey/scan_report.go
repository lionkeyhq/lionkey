package main

import (
	"fmt"
	"io"
)

type scanReportProject struct {
	root, id string
	findings []scanFinding
}

type scanReportKey struct {
	path string
	line int
	name string
}

type scanReport struct {
	kept     map[scanReportKey]string
	projects []scanReportProject
}

func newScanReport() *scanReport {
	return &scanReport{kept: make(map[scanReportKey]string)}
}

func scanFindingKey(f scanFinding) scanReportKey {
	return scanReportKey{f.Path, f.Line, f.Name}
}

func (r *scanReport) keep(f scanFinding, reason string) {
	r.kept[scanFindingKey(f)] = reason
}

func (r *scanReport) print(out io.Writer, findings []scanFinding, dryRun bool) {
	if len(findings) == 0 {
		fmt.Fprintln(out, "沒有找到明碼金鑰。")
		return
	}
	if dryRun {
		fmt.Fprintln(out, "只列出，沒有做任何事：")
		for _, f := range findings {
			fmt.Fprintf(out, "%s:%d  %s\n", f.Path, f.Line, f.Name)
		}
		fmt.Fprintf(out, "找到 %d 個明文金鑰。\n", len(findings))
		return
	}
	// Unify verified results: a Keychain-backed device key need not be readable
	// by every caller, so exposing index membership would create a guessing oracle.
	for _, f := range findings {
		if f.Verified {
			fmt.Fprintln(out, "已收進保險箱（已驗證）：")
			break
		}
	}
	for _, f := range findings {
		if f.Verified {
			fmt.Fprintf(out, "  %s → %s\n", f.Name, f.Label)
		}
	}
	if len(r.projects) > 0 {
		fmt.Fprintln(out, "已改用代理（程式照常可用）：")
		for _, p := range r.projects {
			fmt.Fprintf(out, "  專案：%s\n  package.json 的 dev script\n", p.root)
			for _, f := range p.findings {
				fmt.Fprintf(out, "  %s：%s\n", f.Path, f.Name)
			}
			fmt.Fprintln(out, "  之後請用 npm run dev 啟動（已自動接上 LionKey）")
			fmt.Fprintf(out, "  要還原：lionkey scan --undo %s\n", p.id)
		}
	}
	hasKept := false
	for _, f := range findings {
		if r.kept[scanFindingKey(f)] != "" {
			hasKept = true
			break
		}
	}
	if hasKept {
		fmt.Fprintln(out, "只保管、沒有改檔：")
		for _, f := range findings {
			if reason := r.kept[scanFindingKey(f)]; reason != "" {
				fmt.Fprintf(out, "  %s（%s）：%s\n", f.Name, f.Path, reason)
			}
		}
	}
	for _, f := range findings {
		if !f.Verified && r.kept[scanFindingKey(f)] == "" {
			fmt.Fprintf(out, "金鑰「%s」匯入驗證失敗，請重新處理。\n", f.Label)
		}
	}
	paths := map[string]bool{}
	for _, f := range findings {
		if !f.IsDotenv || !f.Verified || r.kept[scanFindingKey(f)] != "" {
			paths[f.Path] = true
		}
	}
	if len(paths) > 0 {
		fmt.Fprintln(out, "仍留有明碼的檔案：")
		for _, f := range findings {
			if paths[f.Path] {
				fmt.Fprintf(out, "  %s\n", f.Path)
				delete(paths, f.Path)
			}
		}
		fmt.Fprintln(out, "  請手動移除或之後再處理。")
	}
	fmt.Fprintln(out, "建議：這些金鑰曾以明碼存在，建議到各服務重新產生一把新的。")
}

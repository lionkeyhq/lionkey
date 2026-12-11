package main

import "testing"

func TestMachineStatusText(t *testing.T) {
	for _, tc := range []struct {
		name, initial string
		cloud         map[string]string
		want          string
	}{
		{"retired", "使用中", map[string]string{"n1": "revoked"}, "使用中（雲端顯示配對確認失敗、已自行退出；建議執行 lionkey remove-computer 正式撤銷）"},
		{"unconfirmed", "使用中", map[string]string{"n1": "active-unconfirmed"}, "等待新電腦確認"},
		{"active", "使用中", map[string]string{"n1": "active"}, "使用中"},
		{"offline", "使用中", nil, "使用中（未能向雲端確認狀態）"},
		{"trust revoked", "已移除", map[string]string{"n1": "revoked"}, "已移除"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := machineStatusText(tc.initial, "n1", tc.cloud); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

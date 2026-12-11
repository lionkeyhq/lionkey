// lkspike: throwaway LAN discovery spike for E2E-8 S1 (docs/hardening-20261117/e2e8-s1.md).
// Not shipped, not part of the lionkey binary. Kept to record the interface-binding fix
// (mdns.Config.Iface / QueryParam.Interface) that production G13 still needs.
// "lkspike serve" on one computer, "lkspike find" on the other.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/mdns"
)

const service = "_lionkey-spike._tcp"

var lanIface *net.Interface

func rank(ip net.IP) int {
	s := ip.String()
	switch {
	case strings.HasPrefix(s, "192.168."):
		return 0
	case strings.HasPrefix(s, "10."):
		return 1
	default:
		return 2
	}
}

func lanIPv4s() []net.IP {
	var out []net.IP
	best := 9
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip := n.IP.To4(); ip != nil && ip.IsPrivate() && !strings.HasPrefix(ip.String(), "100.") && !strings.Contains(strings.ToLower(ifc.Name), "vethernet") && !strings.Contains(strings.ToLower(ifc.Name), "docker") {
					fmt.Printf("  介面 %s：%s\n", ifc.Name, ip)
					if r := rank(ip); r < best {
						best = r
						c := ifc
						lanIface = &c
						out = []net.IP{ip}
					}
				}
			}
		}
	}
	if lanIface != nil {
		fmt.Printf("  使用介面：%s %v\n", lanIface.Name, out)
	}
	return out
}

func serve() {
	fmt.Println("== lkspike serve（扮演新電腦）")
	ips := lanIPv4s()
	if len(ips) == 0 {
		fmt.Println("找不到區網 IPv4 位址（只有 Tailscale 或沒有網路？）")
		os.Exit(1)
	}
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		fmt.Println("無法開始監聽：", err)
		os.Exit(1)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	b := make([]byte, 8)
	rand.Read(b)
	tag := hex.EncodeToString(b)
	host, _ := os.Hostname()
	svc, err := mdns.NewMDNSService("lkspike-"+tag[:6], service, "", strings.Split(host, ".")[0]+".local.", port, ips, []string{"h=" + tag})
	if err != nil {
		fmt.Println("建立廣播失敗：", err)
		os.Exit(1)
	}
	srv, err := mdns.NewServer(&mdns.Config{Zone: svc, Iface: lanIface, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		fmt.Println("開始廣播失敗（可能被系統擋）：", err)
		os.Exit(1)
	}
	defer srv.Shutdown()
	fmt.Printf("正在廣播，port %d，代號 %s\n請到另一台執行：lkspike find\n（按 Ctrl+C 結束）\n", port, tag[:6])
	for {
		c, err := ln.Accept()
		if err != nil {
			fmt.Println("accept 錯誤：", err)
			continue
		}
		fmt.Printf("%s 有電腦連進來：%s\n", time.Now().Format("15:04:05"), c.RemoteAddr())
		fmt.Fprintf(c, "hello from %s (%s)\n", host, tag[:6])
		c.Close()
	}
}

func find() {
	fmt.Println("== lkspike find（扮演舊電腦）")
	lanIPv4s()
	entries := make(chan *mdns.ServiceEntry, 16)
	found := []*mdns.ServiceEntry{}
	done := make(chan struct{})
	go func() {
		for e := range entries {
			if strings.Contains(e.Name, "lkspike") {
				found = append(found, e)
				fmt.Printf("找到：%s  位址 %v  port %d  %v\n", e.Name, e.AddrV4, e.Port, e.InfoFields)
			}
		}
		close(done)
	}()
	p := mdns.DefaultParams(service)
	p.Entries = entries
	p.Timeout = 5 * time.Second
	p.DisableIPv6 = true
	p.Logger = log.New(io.Discard, "", 0)
	p.Interface = lanIface
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	start := time.Now()
	err := mdns.QueryContext(ctx, p)
	close(entries)
	<-done
	if err != nil {
		fmt.Println("搜尋出錯（可能被系統擋）：", err)
	}
	fmt.Printf("搜尋 %.1f 秒，找到 %d 台\n", time.Since(start).Seconds(), len(found))
	for _, e := range found {
		if e.AddrV4 == nil {
			continue
		}
		addr := net.JoinHostPort(e.AddrV4.String(), fmt.Sprint(e.Port))
		c, err := net.DialTimeout("tcp4", addr, 4*time.Second)
		if err != nil {
			fmt.Printf("連線 %s 失敗：%v\n", addr, err)
			continue
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		c.Close()
		fmt.Printf("✅ 連線 %s 成功，對方說：%s", addr, line)
	}
	if len(found) == 0 {
		fmt.Println("❌ 沒找到。可能：兩台不在同一個網路、網路擋了裝置互相看到、或系統權限被拒。")
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("用法：lkspike serve | lkspike find")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		serve()
	case "find":
		find()
	default:
		fmt.Println("用法：lkspike serve | lkspike find")
		os.Exit(2)
	}
}

package main

// 复现 RAGFlow v1.1.0 的 xlsx 解析内存行为。
// RAGFlow 的三个调用点都是 excelize.OpenReader(bytes.NewReader(data))，
// 不传 Options，即采用 excelize 默认上限：UnzipSizeLimit = 16.8GB。
// 用法: ./probe /tmp/bomb.xlsx

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/xuri/excelize/v2"
)

func peakRSSMB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			var kb int64
			fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:")), "%d", &kb)
			return kb / 1024
		}
	}
	return -1
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: probe <xlsx>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println("read:", err)
		os.Exit(1)
	}
	fmt.Printf("input_size=%.2fMB peakRSS_before=%dMB\n", float64(len(data))/1048576, peakRSSMB())

	f, err := excelize.OpenReader(bytes.NewReader(data))
	if err != nil {
		fmt.Println("open_error:", err)
	} else {
		sheets := f.GetSheetList()
		fmt.Printf("opened_ok sheets=%d\n", len(sheets))
		_ = f.Close()
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Printf("total_alloc=%.1fMB heap_sys=%.1fMB peakRSS_after=%dMB\n",
		float64(ms.TotalAlloc)/1048576, float64(ms.HeapSys)/1048576, peakRSSMB())
}

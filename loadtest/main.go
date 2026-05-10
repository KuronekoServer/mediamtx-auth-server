// loadtest は mediamtx-auth-server の POST /auth エンドポイントに
// 同時多数リクエストを送り、2000人視聴時の耐性を検証する負荷試験ツールです。
//
// 使い方:
//
//	go run ./loadtest [オプション]
//
// 例 (スパイク試験 – 2000同時):
//
//	go run ./loadtest -url http://localhost:8080/auth -concurrency 2000 -requests 4000
//
// 例 (持続負荷試験 – 60秒間):
//
//	go run ./loadtest -url http://localhost:8080/auth -mode sustained -rate 500 -duration 60s
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// authRequest は POST /auth のリクエストボディです。
type authRequest struct {
	User     string `json:"user"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	Action   string `json:"action"`
	Path     string `json:"path"`
}

// errKind はクライアントエラーの種別です。
type errKind int

const (
	errNone        errKind = iota
	errTimeout             // リクエストタイムアウト
	errConnRefused         // 接続拒否 / ホスト未到達
	errOther               // その他ネットワークエラー
)

// result は1リクエスト分の結果です。
type result struct {
	latency    time.Duration
	statusCode int
	kind       errKind
}

func classifyErr(err error) errKind {
	if err == nil {
		return errNone
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errTimeout
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Op == "dial" {
			return errConnRefused
		}
	}
	return errOther
}

func main() {
	// --- フラグ定義 ---
	url := flag.String("url", "http://localhost:8080/auth", "認証エンドポイントURL")
	mode := flag.String("mode", "spike", "試験モード: spike | sustained")
	concurrency := flag.Int("concurrency", 2000, "[spike] 同時リクエスト数")
	totalRequests := flag.Int("requests", 4000, "[spike] 総リクエスト数 (0=concurrencyと同数)")
	rampUpStr := flag.String("ramp", "0s", "[spike] 同時到達までのランプアップ時間 (例: 5s)")
	rate := flag.Int("rate", 500, "[sustained] 1秒あたりのリクエスト数")
	durationStr := flag.String("duration", "30s", "[sustained] 試験時間 (例: 30s, 1m)")
	clientTimeoutStr := flag.String("timeout", "10s", "HTTPクライアントタイムアウト")
	user := flag.String("user", "viewer", "認証ユーザー名 (空=匿名)")
	password := flag.String("password", "", "パスワード (空=パスワードなし)")
	path := flag.String("path", "live/stream", "視聴パス")
	action := flag.String("action", "read", "アクション (read / publish)")
	workerIP := flag.String("ip", "203.0.113.1", "視聴者IPアドレス (テスト用; 203.0.113.0/24はドキュメント用)")
	flag.Parse()

	rampUp, err := time.ParseDuration(*rampUpStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "エラー: ramp の形式が不正です: %v\n", err)
		os.Exit(1)
	}
	duration, err := time.ParseDuration(*durationStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "エラー: duration の形式が不正です: %v\n", err)
		os.Exit(1)
	}
	clientTimeout, err := time.ParseDuration(*clientTimeoutStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "エラー: timeout の形式が不正です: %v\n", err)
		os.Exit(1)
	}

	client := &http.Client{
		Timeout: clientTimeout,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: *concurrency + 100,
			MaxConnsPerHost:     0,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
	}

	body, _ := json.Marshal(authRequest{
		User:     *user,
		Password: *password,
		IP:       *workerIP,
		Action:   *action,
		Path:     *path,
	})

	send := func() result {
		start := time.Now()
		req, err := http.NewRequest(http.MethodPost, *url, bytes.NewReader(body))
		if err != nil {
			return result{kind: errOther}
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		lat := time.Since(start)
		if err != nil {
			return result{latency: lat, kind: classifyErr(err)}
		}
		resp.Body.Close()
		return result{latency: lat, statusCode: resp.StatusCode, kind: errNone}
	}

	fmt.Printf("===== mediamtx-auth-server 負荷試験 =====\n")
	fmt.Printf("エンドポイント : %s\n", *url)
	fmt.Printf("モード         : %s\n", *mode)
	fmt.Printf("ユーザー       : %q  アクション: %s  パス: %s\n", *user, *action, *path)
	fmt.Printf("クライアントTO : %s\n", clientTimeout)
	fmt.Println()

	switch *mode {
	case "spike":
		runSpike(send, *concurrency, *totalRequests, rampUp)
	case "sustained":
		runSustained(send, *rate, duration)
	default:
		fmt.Fprintf(os.Stderr, "エラー: 不明なモード: %s (spike / sustained を指定してください)\n", *mode)
		os.Exit(1)
	}
}

// runSpike は同時 concurrency ゴルーチンで totalRequests 件を処理します。
func runSpike(send func() result, concurrency, totalRequests int, rampUp time.Duration) {
	if totalRequests <= 0 {
		totalRequests = concurrency
	}

	results := make(chan result, totalRequests)
	sem := make(chan struct{}, concurrency)

	var issued atomic.Int64
	var wg sync.WaitGroup

	fmt.Printf("--- スパイク試験 ---\n")
	fmt.Printf("同時接続数: %d  総リクエスト: %d  ランプアップ: %s\n\n", concurrency, totalRequests, rampUp)

	overallStart := time.Now()

	// ランプアップ付き発行
	interval := time.Duration(0)
	if rampUp > 0 && concurrency > 1 {
		interval = rampUp / time.Duration(concurrency)
	}

	for i := 0; i < totalRequests; i++ {
		if interval > 0 && i < concurrency {
			time.Sleep(interval)
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r := send()
			issued.Add(1)
			results <- r
		}()
	}

	wg.Wait()
	close(results)

	elapsed := time.Since(overallStart)
	printStats(results, elapsed, int(issued.Load()))
}

// runSustained は rate req/s を duration の間送り続けます。
func runSustained(send func() result, rate int, duration time.Duration) {
	if rate <= 0 {
		rate = 100
	}

	fmt.Printf("--- 持続負荷試験 ---\n")
	fmt.Printf("レート: %d req/s  時間: %s\n\n", rate, duration)

	ticker := time.NewTicker(time.Second / time.Duration(rate))
	defer ticker.Stop()

	deadline := time.After(duration)
	results := make(chan result, rate*int(duration.Seconds())+1000)

	var wg sync.WaitGroup
	var issued atomic.Int64

	overallStart := time.Now()

	// 進捗表示 goroutine
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				fmt.Printf("  経過: %.0fs  発行済み: %d req\n",
					time.Since(overallStart).Seconds(), issued.Load())
			}
		}
	}()

loop:
	for {
		select {
		case <-deadline:
			break loop
		case <-ticker.C:
			wg.Add(1)
			issued.Add(1)
			go func() {
				defer wg.Done()
				results <- send()
			}()
		}
	}

	wg.Wait()
	close(results)

	elapsed := time.Since(overallStart)
	printStats(results, elapsed, int(issued.Load()))
}

// printStats は結果チャンネルから統計を集計して出力します。
func printStats(results <-chan result, elapsed time.Duration, issued int) {
	var latencies []float64
	var success, timeoutErr, connRefusedErr, netOtherErr, serverErr, otherHTTP int

	for r := range results {
		switch r.kind {
		case errTimeout:
			timeoutErr++
			continue
		case errConnRefused:
			connRefusedErr++
			continue
		case errOther:
			netOtherErr++
			continue
		}
		latencies = append(latencies, float64(r.latency.Milliseconds()))
		switch {
		case r.statusCode == 200:
			success++
		case r.statusCode >= 500:
			serverErr++
		default:
			otherHTTP++
		}
	}

	total := issued
	clientErrTotal := timeoutErr + connRefusedErr + netOtherErr
	fmt.Printf("===== 結果 =====\n")
	fmt.Printf("総リクエスト        : %d\n", total)
	fmt.Printf("成功 (200)          : %d (%.1f%%)\n", success, pct(success, total))
	fmt.Printf("クライアントエラー  : %d (%.1f%%)\n", clientErrTotal, pct(clientErrTotal, total))
	fmt.Printf("  うちタイムアウト  : %d (%.1f%%)\n", timeoutErr, pct(timeoutErr, total))
	fmt.Printf("  うち接続拒否      : %d (%.1f%%)\n", connRefusedErr, pct(connRefusedErr, total))
	fmt.Printf("  うちその他ネット  : %d (%.1f%%)\n", netOtherErr, pct(netOtherErr, total))
	fmt.Printf("サーバーエラー(5xx) : %d (%.1f%%)\n", serverErr, pct(serverErr, total))
	fmt.Printf("その他 (4xx等)      : %d (%.1f%%)\n", otherHTTP, pct(otherHTTP, total))
	fmt.Printf("総経過時間          : %s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("スループット        : %.1f req/s\n", float64(total)/elapsed.Seconds())
	fmt.Println()

	if len(latencies) == 0 {
		fmt.Println("レイテンシデータなし（全リクエストがクライアントエラー）")
		printJudge(0, float64(clientErrTotal)/float64(total)*100, 0)
		return
	}

	sort.Float64s(latencies)
	fmt.Printf("--- レイテンシ (成功+4xx+5xx, ms) ---\n")
	fmt.Printf("  最小   : %.1f ms\n", latencies[0])
	fmt.Printf("  p50    : %.1f ms\n", percentile(latencies, 50))
	fmt.Printf("  p90    : %.1f ms\n", percentile(latencies, 90))
	fmt.Printf("  p95    : %.1f ms\n", percentile(latencies, 95))
	fmt.Printf("  p99    : %.1f ms\n", percentile(latencies, 99))
	fmt.Printf("  p99.9  : %.1f ms\n", percentile(latencies, 99.9))
	fmt.Printf("  最大   : %.1f ms\n", latencies[len(latencies)-1])
	fmt.Printf("  平均   : %.1f ms\n", mean(latencies))
	fmt.Printf("  標準偏差: %.1f ms\n", stddev(latencies))
	fmt.Println()

	p99 := percentile(latencies, 99)
	errRate := float64(clientErrTotal+serverErr) / float64(total) * 100
	printJudge(p99, errRate, float64(success)/float64(total)*100)
}

func printJudge(p99, errRate, successRate float64) {
	fmt.Printf("===== 判定 =====\n")
	judge("p99 レイテンシ < 500ms", p99 < 500)
	judge("エラー率 < 1%", errRate < 1.0)
	judge("成功率 >= 99%", successRate >= 99.0)
}

func judge(label string, ok bool) {
	mark := "OK"
	if !ok {
		mark = "NG"
	}
	fmt.Printf("  [%s] %s\n", mark, label)
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) / float64(total) * 100
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := p / 100 * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	return sorted[lo] + (idx-float64(lo))*(sorted[hi]-sorted[lo])
}

func mean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

func stddev(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := mean(xs)
	s := 0.0
	for _, x := range xs {
		d := x - m
		s += d * d
	}
	return math.Sqrt(s / float64(len(xs)))
}

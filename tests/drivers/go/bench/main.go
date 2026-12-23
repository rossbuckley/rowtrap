package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

type ProductJSON struct {
	ID             int64  `json:"id"`
	SKU            string `json:"sku"`
	Name           string `json:"name"`
	Category       string `json:"category"`
	UnitPriceCents int32  `json:"unit_price_cents"`
}

type ItemJSON struct {
	ID         int64       `json:"id"`
	Qty        int32       `json:"qty"`
	PriceCents int32       `json:"price_cents"`
	Product    ProductJSON `json:"product"`
}

type EventJSON struct {
	ID         int64  `json:"id"`
	SeqNo      int32  `json:"seq_no"`
	EventType  string `json:"event_type"`
	Location   string `json:"location"`
	OccurredAt string `json:"occurred_at"`
}

type OrderJSON struct {
	OrderID        int64       `json:"order_id"`
	Status         string      `json:"status"`
	TotalCents     int32       `json:"total_cents"`
	Items          []ItemJSON  `json:"items"`
	ShippingEvents []EventJSON `json:"shipping_events"`
}

type Metrics struct {
	FrontendQueriesTotal  uint64  `json:"frontend_queries_total"`
	BackendQueriesTotal   uint64  `json:"backend_queries_total"`
	MicroBufferHitsTotal  uint64  `json:"micro_buffer_hits_total"`
	CollapseRatio         float64 `json:"collapse_ratio"`
	QueryReductionPct     float64 `json:"query_reduction_pct"`
	StageTimingsUs        struct {
		FrontendDecodeUs float64 `json:"frontend_decode_us"`
		AstAnalyzeUs     float64 `json:"ast_analyze_us"`
		BufferLookupUs   float64 `json:"buffer_lookup_us"`
		LineageIngestUs  float64 `json:"lineage_ingest_us"`
		UpstreamExecUs   float64 `json:"upstream_exec_us"`
		FrontendWriteUs  float64 `json:"frontend_write_us"`
	} `json:"stage_timings_us"`
}

func renderUserOrdersEndpoint(ctx context.Context, conn *pgx.Conn, uid int64) ([]byte, error) {
	rows, err := conn.Query(ctx, "SELECT id, status, total_cents FROM orders WHERE user_id = $1 ORDER BY id LIMIT 50", uid)
	if err != nil {
		return nil, err
	}
	orders := make([]OrderJSON, 0, 50)
	for rows.Next() {
		var o OrderJSON
		if err := rows.Scan(&o.OrderID, &o.Status, &o.TotalCents); err != nil {
			rows.Close()
			return nil, err
		}
		orders = append(orders, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	prodIdentityMap := make(map[int64]ProductJSON, 256)

	for i := range orders {
		oid := orders[i].OrderID
		iRows, err := conn.Query(ctx, "SELECT id, product_id, qty, price_cents FROM order_items WHERE order_id = $1 ORDER BY id", oid)
		if err != nil {
			return nil, err
		}
		type rawItem struct {
			id, pid int64
			qty, pc int32
		}
		var rItems []rawItem
		for iRows.Next() {
			var ri rawItem
			if err := iRows.Scan(&ri.id, &ri.pid, &ri.qty, &ri.pc); err != nil {
				iRows.Close()
				return nil, err
			}
			rItems = append(rItems, ri)
		}
		iRows.Close()
		if err := iRows.Err(); err != nil {
			return nil, err
		}

		orders[i].Items = make([]ItemJSON, 0, len(rItems))
		for _, ri := range rItems {
			p, ok := prodIdentityMap[ri.pid]
			if !ok {
				err := conn.QueryRow(ctx, "SELECT id, sku, name, category, unit_price_cents FROM products WHERE id = $1", ri.pid).
					Scan(&p.ID, &p.SKU, &p.Name, &p.Category, &p.UnitPriceCents)
				if err != nil {
					return nil, err
				}
				prodIdentityMap[ri.pid] = p
			}
			orders[i].Items = append(orders[i].Items, ItemJSON{
				ID:         ri.id,
				Qty:        ri.qty,
				PriceCents: ri.pc,
				Product:    p,
			})
		}

		eRows, err := conn.Query(ctx, "SELECT id, seq_no, event_type, location, occurred_at FROM shipping_events WHERE order_id = $1 ORDER BY seq_no DESC, id DESC LIMIT 3", oid)
		if err != nil {
			return nil, err
		}
		orders[i].ShippingEvents = make([]EventJSON, 0, 3)
		for eRows.Next() {
			var ev EventJSON
			var ts time.Time
			if err := eRows.Scan(&ev.ID, &ev.SeqNo, &ev.EventType, &ev.Location, &ts); err != nil {
				eRows.Close()
				return nil, err
			}
			ev.OccurredAt = ts.UTC().Format(time.RFC3339)
			orders[i].ShippingEvents = append(orders[i].ShippingEvents, ev)
		}
		eRows.Close()
		if err := eRows.Err(); err != nil {
			return nil, err
		}
	}

	return json.Marshal(map[string]any{"user_id": uid, "orders": orders})
}

func runColdUsers(host, user, pass, db string, port, startUser, numUsers, concurrency int, execMode, resetURL string) ([][]byte, []float64, float64, error) {
	ctx := context.Background()
	auth := user
	if pass != "" {
		auth = user + ":" + pass
	}
	if concurrency < 1 {
		concurrency = 1
	}

	makeCfg := func() (*pgx.ConnConfig, error) {
		cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://%s@%s:%d/%s?sslmode=disable", auth, host, port, db))
		if err != nil {
			return nil, err
		}
		switch execMode {
		case "simple":
			cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		case "describe-exec":
			cfg.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		case "cache-describe":
			cfg.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
		default:
			cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
		}
		return cfg, nil
	}

	conns := make([]*pgx.Conn, concurrency)
	for w := 0; w < concurrency; w++ {
		cfg, err := makeCfg()
		if err != nil {
			return nil, nil, 0, err
		}
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return nil, nil, 0, err
		}
		defer c.Close(ctx)
		// Warm connection on disjoint 50-order user 651+w (outside 1..640), then issue SET barrier to flush MicroBuffer & Lineage
		if _, err := renderUserOrdersEndpoint(ctx, c, int64(651+w)); err != nil {
			return nil, nil, 0, err
		}
		if _, err := c.Exec(ctx, "SET application_name = 'rowtrap_go_bench'"); err != nil {
			return nil, nil, 0, err
		}
		conns[w] = c
	}

	if resetURL != "" {
		req, _ := http.NewRequest(http.MethodPost, resetURL+"/metrics/reset", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, nil, 0, err
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}

	payloads := make([][]byte, numUsers)
	lats := make([]float64, numUsers)

	var wg sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex
	startGate := make(chan struct{})

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func(workerIdx int, workerConn *pgx.Conn) {
			defer wg.Done()
			<-startGate
			for idx := workerIdx; idx < numUsers; idx += concurrency {
				uid := startUser + idx
				t0 := time.Now()
				body, err := renderUserOrdersEndpoint(ctx, workerConn, int64(uid))
				elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
				if err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					return
				}
				payloads[idx] = body
				lats[idx] = elapsed
			}
		}(w, conns[w])
	}

	tWall := time.Now()
	close(startGate)
	wg.Wait()
	wallMs := float64(time.Since(tWall).Microseconds()) / 1000.0

	if firstErr != nil {
		return nil, nil, 0, firstErr
	}
	return payloads, lats, wallMs, nil
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Round((p / 100.0) * float64(len(sorted)-1)))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func mean(vals []float64) float64 {
	var s float64
	for _, x := range vals {
		s += x
	}
	return s / float64(len(vals))
}

func main() {
	label := flag.String("label", "BENCHMARK", "")
	vanillaPort := flag.Int("vanilla-port", 5432, "")
	rowtrapPort := flag.Int("rowtrap-port", 6432, "")
	metricsURL := flag.String("metrics-url", "http://127.0.0.1:9432", "")
	startUser := flag.Int("start-user", 1, "")
	numUsers := flag.Int("num-users", 20, "")
	minSpeedup := flag.Float64("min-p50-speedup", 1.8, "")
	minP99Speedup := flag.Float64("min-p99-speedup", 0.0, "")
	minThroughputSpeedup := flag.Float64("min-throughput-speedup", 0.0, "")
	minReduction := flag.Float64("min-reduction-pct", 85.0, "")
	execMode := flag.String("mode", "exec", "pgx QueryExecMode: exec | describe-exec | cache-describe")
	concurrency := flag.Int("concurrency", 1, "concurrent client connections")
	flag.Parse()

	host := os.Getenv("PGHOST")
	if host == "" {
		host = "127.0.0.1"
	}
	user := os.Getenv("PGUSER")
	if user == "" {
		user = "postgres"
	}
	pass := os.Getenv("PGPASSWORD")
	db := os.Getenv("PGDATABASE")
	if db == "" {
		db = "rowtrap"
	}

	vBodies, vLats, vWallMs, err := runColdUsers(host, user, pass, db, *vanillaPort, *startUser, *numUsers, *concurrency, *execMode, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Vanilla benchmark error: %v\n", err)
		os.Exit(1)
	}
	sBodies, sLats, sWallMs, err := runColdUsers(host, user, pass, db, *rowtrapPort, *startUser, *numUsers, *concurrency, *execMode, *metricsURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Rowtrap benchmark error: %v\n", err)
		os.Exit(1)
	}

	vHasher := sha256.New()
	sHasher := sha256.New()
	for i := 0; i < *numUsers; i++ {
		if !bytes.Equal(vBodies[i], sBodies[i]) {
			fmt.Fprintf(os.Stderr, "FATAL: JSON mismatch on cold user_id=%d!\n", *startUser+i)
			os.Exit(1)
		}
		vHasher.Write(vBodies[i])
		sHasher.Write(sBodies[i])
	}
	digestHex := fmt.Sprintf("%x", sHasher.Sum(nil))[:16]
	if fmt.Sprintf("%x", vHasher.Sum(nil))[:16] != digestHex {
		fmt.Fprintln(os.Stderr, "FATAL: Aggregate SHA-256 mismatch!")
		os.Exit(1)
	}

	resp, err := http.Get(*metricsURL + "/metrics")
	if err != nil {
		fmt.Fprintf(os.Stderr, "metrics error: %v\n", err)
		os.Exit(1)
	}
	rawM, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var m Metrics
	_ = json.Unmarshal(rawM, &m)

	vSorted := append([]float64(nil), vLats...)
	sSorted := append([]float64(nil), sLats...)
	sort.Float64s(vSorted)
	sort.Float64s(sSorted)

	vMean, vP50, vP95, vP99 := mean(vLats), pct(vSorted, 50), pct(vSorted, 95), pct(vSorted, 99)
	sMean, sP50, sP95, sP99 := mean(sLats), pct(sSorted, 50), pct(sSorted, 95), pct(sSorted, 99)
	spMean := vMean / math.Max(sMean, 0.001)
	spP50 := vP50 / math.Max(sP50, 0.001)
	spP99 := vP99 / math.Max(sP99, 0.001)

	vThroughput := float64(*numUsers) / math.Max(vWallMs/1000.0, 0.000001)
	sThroughput := float64(*numUsers) / math.Max(sWallMs/1000.0, 0.000001)
	spThroughput := sThroughput / math.Max(vThroughput, 0.001)

	fePerReq := float64(m.FrontendQueriesTotal) / float64(*numUsers)
	bePerReq := float64(m.BackendQueriesTotal) / float64(*numUsers)

	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf(" %s\n", *label)
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf(" Workers / Cold Requests    : %d workers | %d cold users (user_ids %d..%d)\n",
		*concurrency, *numUsers, *startUser, *startUser+*numUsers-1)
	fmt.Printf(" JSON Payload Equivalence   : 100.0%% IDENTICAL (%d/%d byte & SHA-256:%s match)\n",
		*numUsers, *numUsers, digestHex)
	fmt.Printf(" Queries / Endpoint Request : %.1f -> %.1f (%.2fx collapse | %.1f%% reduction)\n",
		fePerReq, bePerReq, m.CollapseRatio, m.QueryReductionPct)
	fmt.Printf(" Total Queries (%3d Reqs)   : %d frontend -> %d backend (%d zero-RTT micro-buffer hits)\n",
		*numUsers, m.FrontendQueriesTotal, m.BackendQueriesTotal, m.MicroBufferHitsTotal)
	if *concurrency > 1 {
		fmt.Printf(" Total Wall-Clock & QPS     : Vanilla=%7.1f ms (%6.1f req/s) | Rowtrap=%7.1f ms (%7.1f req/s) [%5.2fx throughput]\n",
			vWallMs, vThroughput, sWallMs, sThroughput, spThroughput)
	}
	fmt.Printf(" Vanilla Latency (ms)       : mean=%7.2f | p50=%7.2f | p95=%7.2f | p99=%7.2f\n",
		vMean, vP50, vP95, vP99)
	fmt.Printf(" Rowtrap  Latency (ms)       : mean=%7.2f | p50=%7.2f | p95=%7.2f | p99=%7.2f\n",
		sMean, sP50, sP95, sP99)
	fmt.Printf(" Endpoint Speedup           : mean=%6.2fx | p50=%6.2fx | p99=%6.2fx\n",
		spMean, spP50, spP99)
	st := m.StageTimingsUs
	n := float64(*numUsers)
	fmt.Printf(" Rowtrap Hot-Path (us/req)   : decode=%.0f | ast=%.0f | buf=%.0f | lineage=%.0f | pg_io=%.0f | write=%.0f\n",
		st.FrontendDecodeUs/n, st.AstAnalyzeUs/n, st.BufferLookupUs/n, st.LineageIngestUs/n, st.UpstreamExecUs/n, st.FrontendWriteUs/n)
	fmt.Println("--------------------------------------------------------------------------------")

	if *minReduction > 0 && m.QueryReductionPct < *minReduction {
		fmt.Fprintf(os.Stderr, "FAIL: query reduction %.1f%% < required %.1f%%\n", m.QueryReductionPct, *minReduction)
		os.Exit(1)
	}
	if *minSpeedup > 0 && spP50 < *minSpeedup {
		fmt.Fprintf(os.Stderr, "FAIL: p50 speedup %.2fx < required %.2fx\n", spP50, *minSpeedup)
		os.Exit(1)
	}
	if *minP99Speedup > 0 && spP99 < *minP99Speedup {
		fmt.Fprintf(os.Stderr, "FAIL: p99 speedup %.2fx < required %.2fx\n", spP99, *minP99Speedup)
		os.Exit(1)
	}
	if *minThroughputSpeedup > 0 && spThroughput < *minThroughputSpeedup {
		fmt.Fprintf(os.Stderr, "FAIL: throughput speedup %.2fx < required %.2fx\n", spThroughput, *minThroughputSpeedup)
		os.Exit(1)
	}
}

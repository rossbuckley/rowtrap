package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"runtime"

	"github.com/jackc/pgx/v5"
)

type OrderItemRow struct {
	ID         int64 `json:"id"`
	OrderID    int64 `json:"order_id"`
	ProductID  int64 `json:"product_id"`
	Qty        int32 `json:"qty"`
	PriceCents int32 `json:"price_cents"`
}

type OrderBundle struct {
	OrderID    int64          `json:"order_id"`
	Status     string         `json:"status"`
	TotalCents int32          `json:"total_cents"`
	Items      []OrderItemRow `json:"items"`
	Top2       []OrderItemRow `json:"top2"`
}

type WorkloadResult struct {
	MainOrders  []OrderBundle  `json:"main_orders"`
	EmptyOrders [][]OrderItemRow `json:"empty_orders"`
}

type Metrics struct {
	FrontendQueriesTotal   uint64  `json:"frontend_queries_total"`
	BackendQueriesTotal    uint64  `json:"backend_queries_total"`
	NegativeCacheHitsTotal uint64  `json:"negative_cache_hits_total"`
	QueryReductionPct      float64 `json:"query_reduction_pct"`
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func resetMetrics(metricsURL string) error {
	req, err := http.NewRequest(http.MethodPost, metricsURL+"/metrics/reset", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return nil
}

func fetchMetrics(metricsURL string) (Metrics, error) {
	var m Metrics
	resp, err := http.Get(metricsURL + "/metrics")
	if err != nil {
		return m, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(body, &m)
	return m, err
}

func runPgxWorkload(ctx context.Context, connStr string, mode pgx.QueryExecMode, doReset bool, metricsURL string) (WorkloadResult, error) {
	var out WorkloadResult
	cfg, err := pgx.ParseConfig(connStr)
	if err != nil {
		return out, err
	}
	cfg.DefaultQueryExecMode = mode

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return out, err
	}
	defer conn.Close(ctx)

	if doReset {
		if err := resetMetrics(metricsURL); err != nil {
			return out, err
		}
	}

	// 1. Fetch 50 cold orders using pgx binary wire protocol (`format = 1` for int8/int4/text)
	rows, err := conn.Query(ctx, "SELECT id, status, total_cents FROM orders WHERE user_id = $1 ORDER BY id LIMIT 50", int64(53))
	if err != nil {
		return out, err
	}
	type ordHdr struct {
		id     int64
		status string
		total  int32
	}
	var hdrs []ordHdr
	for rows.Next() {
		var h ordHdr
		if err := rows.Scan(&h.id, &h.status, &h.total); err != nil {
			rows.Close()
			return out, err
		}
		hdrs = append(hdrs, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(hdrs) != 50 {
		return out, fmt.Errorf("expected 50 orders, got %d", len(hdrs))
	}

	for _, h := range hdrs {
		// Parameterized $1 N+1 with binary parameter & binary result columns
		iRows, err := conn.Query(
			ctx,
			"SELECT id, order_id, product_id, qty, price_cents FROM order_items WHERE order_id = $1 ORDER BY id",
			h.id,
		)
		if err != nil {
			return out, err
		}
		var items []OrderItemRow
		for iRows.Next() {
			var it OrderItemRow
			if err := iRows.Scan(&it.ID, &it.OrderID, &it.ProductID, &it.Qty, &it.PriceCents); err != nil {
				iRows.Close()
				return out, err
			}
			items = append(items, it)
		}
		iRows.Close()
		if err := iRows.Err(); err != nil {
			return out, err
		}

		// Per-key ORDER BY + LIMIT 2 over binary wire format
		tRows, err := conn.Query(
			ctx,
			"SELECT id, order_id, product_id, qty, price_cents FROM order_items WHERE order_id = $1 ORDER BY price_cents DESC, id ASC LIMIT 2",
			h.id,
		)
		if err != nil {
			return out, err
		}
		var top2 []OrderItemRow
		for tRows.Next() {
			var it OrderItemRow
			if err := tRows.Scan(&it.ID, &it.OrderID, &it.ProductID, &it.Qty, &it.PriceCents); err != nil {
				tRows.Close()
				return out, err
			}
			top2 = append(top2, it)
		}
		tRows.Close()
		if err := tRows.Err(); err != nil {
			return out, err
		}
		if len(top2) != 2 || top2[0].PriceCents < top2[1].PriceCents {
			return out, fmt.Errorf("top2 invariant broken on order %d: %+v", h.id, top2)
		}

		out.MainOrders = append(out.MainOrders, OrderBundle{
			OrderID:    h.id,
			Status:     h.status,
			TotalCents: h.total,
			Items:      items,
			Top2:       top2,
		})
	}

	// 3. Empty keys (15 zero-item orders in 49951..50000)
	eOrdRows, err := conn.Query(ctx, "SELECT id FROM orders WHERE id BETWEEN 49951 AND 50000 ORDER BY id")
	if err != nil {
		return out, err
	}
	var edgeIDs []int64
	for eOrdRows.Next() {
		var id int64
		if err := eOrdRows.Scan(&id); err != nil {
			eOrdRows.Close()
			return out, err
		}
		edgeIDs = append(edgeIDs, id)
	}
	eOrdRows.Close()
	if len(edgeIDs) != 50 {
		return out, fmt.Errorf("expected 50 edge orders, got %d", len(edgeIDs))
	}

	emptyCount := 0
	for _, eid := range edgeIDs {
		cRows, err := conn.Query(
			ctx,
			"SELECT id, order_id, product_id, qty, price_cents FROM order_items WHERE order_id = $1 ORDER BY id",
			eid,
		)
		if err != nil {
			return out, err
		}
		items := make([]OrderItemRow, 0)
		for cRows.Next() {
			var it OrderItemRow
			if err := cRows.Scan(&it.ID, &it.OrderID, &it.ProductID, &it.Qty, &it.PriceCents); err != nil {
				cRows.Close()
				return out, err
			}
			items = append(items, it)
		}
		cRows.Close()
		if err := cRows.Err(); err != nil {
			return out, err
		}
		if len(items) == 0 {
			emptyCount++
		}
		out.EmptyOrders = append(out.EmptyOrders, items)
	}
	if emptyCount != 15 {
		return out, fmt.Errorf("expected 15 empty orders, got %d", emptyCount)
	}

	return out, nil
}

func main() {
	ctx := context.Background()
	host := envOr("PGHOST", "127.0.0.1")
	vPort := envOr("VANILLA_PORT", "5432")
	sPort := envOr("ROWTRAP_PORT", "6432")
	user := envOr("PGUSER", "postgres")
	db := envOr("PGDATABASE", "rowtrap")
	metricsURL := envOr("ROWTRAP_METRICS_URL", "http://127.0.0.1:9432")

	passPart := ""
	if pw := os.Getenv("PGPASSWORD"); pw != "" {
		passPart = ":" + pw
	}
	vURL := fmt.Sprintf("postgres://%s%s@%s:%s/%s?sslmode=disable", user, passPart, host, vPort, db)
	sURL := fmt.Sprintf("postgres://%s%s@%s:%s/%s?sslmode=disable", user, passPart, host, sPort, db)

	modes := []struct {
		name string
		mode pgx.QueryExecMode
	}{
		{"CacheStatement (prepared binary format=1)", pgx.QueryExecModeCacheStatement},
		{"DescribeExec (unprepared binary format=1)", pgx.QueryExecModeDescribeExec},
	}

	for _, mSpec := range modes {
		vRes, err := runPgxWorkload(ctx, vURL, mSpec.mode, false, metricsURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Vanilla pgx error (%s): %v\n", mSpec.name, err)
			os.Exit(1)
		}
		sRes, err := runPgxWorkload(ctx, sURL, mSpec.mode, true, metricsURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Rowtrap pgx error (%s): %v\n", mSpec.name, err)
			os.Exit(1)
		}
		if !reflect.DeepEqual(vRes, sRes) {
			fmt.Fprintf(os.Stderr, "FATAL: Go pgx/v5 results diverged under %s!\n", mSpec.name)
			os.Exit(1)
		}
		m, err := fetchMetrics(metricsURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "metrics error: %v\n", err)
			os.Exit(1)
		}
		if m.BackendQueriesTotal > 18 {
			fmt.Fprintf(os.Stderr, "FATAL: expected <= 18 backend queries in Go pgx (%s), got %d\n", mSpec.name, m.BackendQueriesTotal)
			os.Exit(1)
		}
		if m.NegativeCacheHitsTotal < 14 {
			fmt.Fprintf(os.Stderr, "FATAL: expected >= 14 negative cache hits in Go pgx (%s), got %d\n", mSpec.name, m.NegativeCacheHitsTotal)
			os.Exit(1)
		}
		fmt.Printf(
			"[PASS] Go (%s) pgx/v5 [%s] | 100.0%% bit-for-bit binary wire match | queries collapsed %d -> %d (%.1f%% reduction, negative_hits=%d)\n",
			runtime.Version(),
			mSpec.name,
			m.FrontendQueriesTotal,
			m.BackendQueriesTotal,
			m.QueryReductionPct,
			m.NegativeCacheHitsTotal,
		)
	}
}

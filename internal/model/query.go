package model

// QueryRequest describes a tenant-scoped SiQL query execution request.
type QueryRequest struct {
	Query   string `json:"query"`
	StartNS int64  `json:"start_ns"`
	EndNS   int64  `json:"end_ns"`
	Limit   int    `json:"limit"`
}

// QueryStats reports segment pruning and scan telemetry for a completed query.
type QueryStats struct {
	SegmentsEvaluated int     `json:"segments_evaluated"`
	SegmentsPruned    int     `json:"segments_pruned"`
	RowsScanned       int64   `json:"rows_scanned"`
	HotRowsScanned    int64   `json:"hot_rows_scanned"`
	DurationMS        float64 `json:"duration_ms"`
}

// QueryResult holds tabular or raw rows produced by the SiQL engine.
type QueryResult struct {
	Signal  SignalType       `json:"signal"`
	Columns []string         `json:"columns"`
	Rows    []map[string]any `json:"rows"`
	Stats   QueryStats       `json:"stats"`
}

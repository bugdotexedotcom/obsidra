package llmrec

import (
	"log"
	"time"

	"obsidra/db"
)

// RepriceUnknown fills in the cost of metering rows recorded before a model's price
// was known: rows whose model now has a rate (hand-written or learned from the
// provider catalogue) get the same estimate a live call would, marked as such.
//
// This exists because a model added to a provider after the fact — or a catalogue
// fetched for the first time — would otherwise leave all earlier calls permanently
// "unknown", understating the total forever. Only NULL rows inside the window are
// touched, so provider-reported figures are never overwritten.
func RepriceUnknown(pg *db.DB, since time.Time) (int64, error) {
	if pg == nil {
		return 0, nil
	}
	// Never re-estimate a call that had no billable usage (a failed/aborted call is not
	// "priced 0.00"), and never guess over a call whose provider bill can be fetched by
	// its generation id: provider-reported cost is exact, an estimate is not.
	rows, err := pg.Query(`SELECT DISTINCT model FROM llm_usage
WHERE cost_usd IS NULL AND model IS NOT NULL
  AND COALESCE(cost_source,'') <> 'no_usage'
  AND COALESCE(generation_id,'') = ''
  AND ts >= $1`, since)
	if err != nil {
		return 0, err
	}
	models := make([]string, 0, 16)
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			rows.Close()
			return 0, err
		}
		models = append(models, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	var updated int64
	for _, m := range models {
		rate, source, ok := rateFor(m)
		if !ok {
			continue // still unpriced: leave it unknown rather than guess
		}
		// The same formula Cost() applies, in SQL so history is fixed in one statement.
		res, err := pg.Exec(`
UPDATE llm_usage SET
  cost_usd = (GREATEST(input_tokens - LEAST(cache_read, input_tokens), 0) * $2
            + LEAST(cache_read, input_tokens) * $3
            + cache_write * $4
            + output_tokens * $5) / 1000000.0,
  cost_source = $6
WHERE cost_usd IS NULL AND model = $1 AND ts >= $7
  AND COALESCE(cost_source,'') <> 'no_usage'
  AND COALESCE(generation_id,'') = ''`,
			m, rate.InputPerM, rate.CacheReadPerM, rate.CacheWritePerM, rate.OutputPerM, source, since)
		if err != nil {
			return updated, err
		}
		n, _ := res.RowsAffected()
		updated += n
	}
	if updated > 0 {
		log.Printf("[pricing] repriced %d historical calls now that %d models have rates", updated, len(models))
	}
	return updated, nil
}

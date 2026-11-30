package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"obsidra/db"
	"obsidra/notify"
)

// Global setting keys (stored in the settings key-value table, no new table needed).
const (
	// settingNotifyEnabled is the master push switch. On by default: it is a one-switch kill
	// switch for maintenance windows,
	// not a feature gate — the real gate is whether any channel is configured.
	settingNotifyEnabled = "notify_enabled"
	// settingNotifyPublicBaseURL is the externally reachable address used to build finding detail links
	// (e.g. https://obsidra.example.com). Left empty, messages carry no detail link button.
	// The project had no reusable external-address setting, so this is a new one.
	settingNotifyPublicBaseURL = "notify_public_base_url"
	// settingNotifyDigestMinutes is the digest interval in minutes.
	settingNotifyDigestMinutes = "notify_digest_interval_min"
)

const (
	// notifyTick is the delivery engine's poll interval. 3 seconds is the engine's realtime ceiling
	// and the main source of latency between a finding landing in the DB and the message reaching IM.
	notifyTick = 3 * time.Second
	// notifyLease is the lease taken when claiming deliveries. It must be significantly larger than the worst-case cost of one delivery
	// (the notify package's HTTP client timeout is 15 seconds), otherwise the same row can be
	// delivered by two dispatchers at once.
	notifyLease = 3 * time.Minute
	// notifyFanOutPerTick caps how many events are fanned out per round, so enabling a channel for the first time
	// does not expand the whole historical backlog into deliveries at once.
	notifyFanOutPerTick = 200
	// notifyDefaultDigestMinutes is the default digest interval.
	notifyDefaultDigestMinutes = 30
	// notifyUnlimitedBurstPerTick is the per-round delivery cap for a channel with no rate limit.
	// It exists so that "one unlimited channel + a scan that turns up thousands of findings" cannot turn
	// a single round into a long blocking loop.
	notifyUnlimitedBurstPerTick = 50
	// notifyMaxSendsPerChannelPerTick is how many deliveries one channel may send per round.
	//
	// This cap is derived backwards from the **lease duration**: claiming a row stamps a lease (notifyLease = 3 minutes),
	// so if a round sends enough rows in sequence for the worst case to exceed the lease, the lease expires before the last few finish.
	// Within one process it does not matter (Run is a single goroutine running serially, ticks never re-enter), but with **two
	// processes on the same database** the peer reclaims the expired rows and sends them again, double-increments
	// attempts, and marks them failed while the original process is still delivering.
	//
	// Value: 3 minute lease / 30 second send timeout = 6 **exactly exhausts the lease** with zero margin,
	// so it is not usable; 5 leaves a 30 second margin on a 150 second worst case. The relationship is pinned by
	// TestNotifyTickBudgetFitsWithinLease — changing notifyLease,
	// notifySendTimeout, or this value makes that assertion fail.
	notifyMaxSendsPerChannelPerTick = 5
	// notifySendTimeout is the timeout of one delivery. It also determines the value of the constant above:
	// their product must not exceed notifyLease, see TestNotifyTickBudgetFitsWithinLease.
	notifySendTimeout = 30 * time.Second
)

// notifyBackoff is the backoff sequence for failed retries, indexed by attempts already made.
// 3 chances (including the first) corresponds to db.MaxNotifyAttempts; both must change together.
var notifyBackoff = []time.Duration{
	time.Second,
	5 * time.Second,
	30 * time.Second,
}

// Notifier is the delivery engine for vulnerability pushes.
//
// It runs alongside the Scheduler as its own goroutine (see server.New). It deliberately does not reuse
// the Scheduler's tick: the realtime requirement of push (3 seconds) differs from the trigger cadence,
// and their failures stay independent — a stuck push must not affect agent triggering.
type Notifier struct {
	s  *Server
	pg *db.DB

	// mu guards buckets. There are few channels and contention is low, so one mutex is enough; a finer-grained
	// structure is not worth introducing.
	mu      sync.Mutex
	buckets map[int64]*notifyBucket
}

// notifyBucket is the token bucket of a single channel.
//
// A token bucket is used instead of a "count per minute then reset" sliding window because the latter has bad boundary effects:
// sending 20 at the end of a window and 20 a moment later is 40 in one second as far as the platform is concerned,
// which gets rate-limited; a token bucket refills at a constant rate and avoids that burst naturally.
type notifyBucket struct {
	tokens   float64
	lastFill time.Time
}

func newNotifier(s *Server) *Notifier {
	return &Notifier{s: s, pg: s.m.pg, buckets: map[int64]*notifyBucket{}}
}

// Run loops until ctx ends. Started once by server.New.
func (n *Notifier) Run(ctx context.Context) {
	if n.pg == nil {
		return
	}
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.step(ctx)
		}
	}
}

// step runs one round: fan out new events, then deliver due tasks.
//
// A failure in any step is only logged and never breaks the loop — a notification fault must never escalate to a process-level problem.
// Every tick is independent and the next round retries naturally.
func (n *Notifier) step(ctx context.Context) {
	if !n.enabled() {
		return
	}
	if _, _, err := n.pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
		log.Printf("[notify] fan-out of events failed: %v", err)
		return
	}
	channels, err := n.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[notify] reading channels failed: %v", err)
		return
	}
	baseURL := n.publicBaseURL()
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		// The token bucket unit is **message count** (equivalent to HTTP requests), not finding count.
		// In realtime mode they are the same (one finding, one message); in digest mode a whole batch of findings becomes
		// one message, so only one token is spent.
		//
		// Both modes ask the token bucket first and claim by quota afterwards — the order must not be reversed, otherwise a delivery
		// blocked by the rate limit has already burned a retry.
		now := time.Now()
		if ch.Mode == db.NotifyModeDigest {
			tokens, claimLimit := digestTickPlan()
			if n.takeTokens(ch.ID, ch.RatePerMin, tokens, now) <= 0 {
				continue
			}
			n.stepDigest(ctx, ch, claimLimit, baseURL)
			continue
		}
		allow := n.takeTokens(ch.ID, ch.RatePerMin, notifyMaxSendsPerChannelPerTick, now)
		if allow <= 0 {
			continue
		}
		n.stepRealtime(ctx, ch, allow, baseURL)
	}
}

// digestTickPlan returns this round's token cost and batch size bound for a digest channel.
//
// The two return values have **two different dimensions**, which is exactly why this is its own function:
//
//   - tokens is the message count. A batch of findings becomes one message and one HTTP request, so it is always 1.
//     rate_per_min therefore still applies to digest (at most that many digest messages per minute).
//   - claimLimit is how many findings this batch may hold. It is bounded only by memory, not by the request budget.
//
// To make rate_per_min apply to digest, the per-round request budget
// (notifyMaxSendsPerChannelPerTick, derived from the lease) was once passed down directly as the batch size.
// The consequence: a channel with rate_per_min=20 refills only 1 token per 3 second tick, so every digest
// message held 1 finding — digest degraded into "realtime push with digest wording", and readers received a stream of
// "1 new finding in the last 30 minutes" while db.MaxDigestBatchSize was never reachable.
//
// The symptom is hard to spot in end-to-end tests (existing cases pass a large limit to
// stepDigest by hand, bypassing the quota math in step), so the decision is collected here and pinned by
// TestDigestTickPlanDecouplesBatchSizeFromSendBudget.
func digestTickPlan() (tokens, claimLimit int) {
	return 1, db.MaxDigestBatchSize
}

// stepRealtime claims and delivers a channel's realtime tasks, one message per finding.
func (n *Notifier) stepRealtime(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	deliveries, err := n.pg.ClaimRealtimeDeliveries(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] claiming realtime deliveries failed channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel kind %q is not registered", ch.Kind))
		return
	}
	for _, dl := range deliveries {
		msg, err := n.renderSingle(ctx, dl, baseURL)
		if err != nil {
			// A render failure is a local data problem; retrying will not help.
			_ = n.pg.FailDeliveries(ctx, []int64{dl.ID}, err.Error())
			continue
		}
		n.send(ctx, channel, cfg, msg, []*db.NotificationDelivery{dl})
	}
}

// stepDigest aggregates a channel's pending deliveries into one message when the batch is due.
func (n *Notifier) stepDigest(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	window := n.digestInterval()
	due, err := n.pg.DigestBatchDue(ctx, ch.ID, window)
	if err != nil {
		log.Printf("[notify] checking the digest batch failed channel=%d: %v", ch.ID, err)
		return
	}
	if !due {
		return
	}
	deliveries, err := n.pg.ClaimDigestBatch(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] claiming the digest batch failed channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel kind %q is not registered", ch.Kind))
		return
	}
	msg, included, err := n.renderBatch(ctx, deliveries, baseURL, int(window.Minutes()))
	if err != nil {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), err.Error())
		return
	}
	// Deliveries whose snapshot is broken and did not make it into the message must be failed explicitly. Otherwise they stay
	// outside included, in neither the message nor the failure list — on a successful send their state is missed by the
	// later batch update and they sit in sending forever until the lease expires and they are reclaimed repeatedly.
	if skipped := excludeDeliveries(deliveries, included); len(skipped) > 0 {
		reason := "event snapshot could not be parsed, this finding cannot be rendered into a message"
		if fErr := n.pg.FailDeliveries(ctx, deliveryIDs(skipped), reason); fErr != nil {
			log.Printf("[notify] failing deliveries with broken snapshots channel=%s ids=%v: %v", ch.Kind, deliveryIDs(skipped), fErr)
		}
		log.Printf("[notify] skipped %d deliveries with unparseable snapshots channel=%d", len(skipped), ch.ID)
	}
	// Hand only the ones that made it into the message to send: included[i] corresponds strictly to msg.Items[i],
	// and send relies on that correspondence to apply "the channel reported it fits the first K" to the right delivery rows.
	n.send(ctx, channel, cfg, msg, included)
}

// send delivers and transitions state by the result.
//
// A batch of deliveries (possibly dozens in digest mode) shares one send result: either delivered, or the whole batch retries.
// No per-row retry — the digest message is one unit, and resending part of it corrupts the batch semantics.
//
// The one exception is **splitting caused by a channel length limit**: the channel reports it only fit the first K,
// so from K+1 on they must wait for the next batch instead of being marked successful along with the rest. Otherwise the cut-off
// findings are neither in the message nor in the failure list and vanish completely.
func (n *Notifier) send(ctx context.Context, channel notify.Channel, cfg map[string]any, msg notify.Message, deliveries []*db.NotificationDelivery) {
	// Set a cap on one delivery so one stuck channel does not hold up every remaining channel this round.
	sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	delivered, err := channel.Send(sendCtx, cfg, msg)
	if err == nil && delivered > 0 {
		if delivered > len(deliveries) {
			// The channel cannot report more delivered than were sent; if it happens the render layer miscalculated,
			// so treat it as all delivered and record the problem — better than corrupting the records.
			log.Printf("[notify] channel reported %d delivered, more than the %d sent channel=%s, treating all as delivered",
				delivered, len(deliveries), channel.Kind())
			delivered = len(deliveries)
		}
		sent, rest := deliveries[:delivered], deliveries[delivered:]
		if err := n.pg.MarkDeliveriesSent(ctx, deliveryIDs(sent)); err != nil {
			log.Printf("[notify] marking as delivered failed channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(sent), err)
		}
		if len(rest) > 0 {
			// This message hit the channel length limit: the rest go back to the queue at once and continue on the next tick.
			// Use DeferDeliveries rather than RescheduleDeliveries — this is not a failure and
			// must not consume the retry budget (claiming already optimistically +1'd it, and that is decremented back).
			if err := n.pg.DeferDeliveries(ctx, deliveryIDs(rest),
				fmt.Sprintf("message reached the channel length limit, only the first %d were delivered, the rest wait for the next batch", delivered)); err != nil {
				log.Printf("[notify] queuing the remainder after a split failed channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(rest), err)
			}
		}
		return
	}
	if err == nil {
		// The channel neither errored nor reported how many were delivered. Treat it as a failure (with backoff)
		// so the delivery is not reclaimed over and over and never marked.
		err = fmt.Errorf("channel did not report a delivered count (delivered=%d)", delivered)
	}

	// Failure handling is decided **per row**, not by the batch's max attempts.
	//
	// It used to be `if maxAttempts(deliveries) >= MaxNotifyAttempts` failing the whole batch, but the rows in a batch
	// do not share the same attempt count: an old delivery that already retried twice (attempts=2) dragged fresh
	// deliveries in the same batch (attempts=1) into failed — a new finding was lost forever without a single retry,
	// the exact opposite of "do not let old rows sink new ones".
	permanent := notify.IsPermanent(err)
	var failIDs, exhaustedIDs []int64
	byDelay := map[time.Duration][]int64{}
	for _, dl := range deliveries {
		switch {
		case permanent:
			failIDs = append(failIDs, dl.ID)
		case dl.Attempts >= db.MaxNotifyAttempts:
			exhaustedIDs = append(exhaustedIDs, dl.ID)
		default:
			delay := notifyBackoff[min(dl.Attempts, len(notifyBackoff)-1)]
			byDelay[delay] = append(byDelay[delay], dl.ID)
		}
	}

	if len(failIDs) > 0 {
		if fErr := n.pg.FailDeliveries(ctx, failIDs, err.Error()); fErr != nil {
			log.Printf("[notify] setting the failed state errored channel=%s ids=%v: %v", channel.Kind(), failIDs, fErr)
		}
	}
	if len(exhaustedIDs) > 0 {
		reason := fmt.Sprintf("still failing after %d retries: %s", db.MaxNotifyAttempts, err)
		if fErr := n.pg.FailDeliveries(ctx, exhaustedIDs, reason); fErr != nil {
			log.Printf("[notify] setting the failed state errored channel=%s ids=%v: %v", channel.Kind(), exhaustedIDs, fErr)
		}
	}
	// Reschedule grouped by delay: there are only 3 backoff steps, so groups are naturally few and there is no need for one
	// UPDATE per row (that would cost 500 round trips for a 500 row batch).
	for delay, group := range byDelay {
		if rErr := n.pg.RescheduleDeliveries(ctx, group, delay, err.Error()); rErr != nil {
			log.Printf("[notify] rescheduling deliveries failed channel=%s ids=%v: %v", channel.Kind(), group, rErr)
		}
	}
	if len(failIDs)+len(exhaustedIDs) > 0 {
		log.Printf("[notify] delivery failed channel=%d kind=%s permanent=%d exhausted=%d retrying=%d: %s",
			deliveries[0].ChannelID, channel.Kind(), len(failIDs), len(exhaustedIDs), len(byDelay), err)
	}
}

// excludeDeliveries returns those in all that are not in keep (compared by pointer identity).
// Used to find deliveries that did not make it into the message — they must be handled explicitly, not left in limbo.
func excludeDeliveries(all, keep []*db.NotificationDelivery) []*db.NotificationDelivery {
	inKeep := make(map[*db.NotificationDelivery]bool, len(keep))
	for _, dl := range keep {
		inKeep[dl] = true
	}
	var out []*db.NotificationDelivery
	for _, dl := range all {
		if !inKeep[dl] {
			out = append(out, dl)
		}
	}
	return out
}

// adapt fetches the channel implementation and parses its config.
// ok=false means the kind is not registered; the delivery should fail outright rather than retry forever.
func (n *Notifier) adapt(ch *db.NotificationChannel) (notify.Channel, map[string]any, bool) {
	channel, ok := notify.Get(ch.Kind)
	if !ok {
		return nil, nil, false
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		// On a config parse failure hand back an empty map: the channel's own Validate reports "which field is missing",
		// and that error guides the user's fix better than a JSON parse error.
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return channel, cfg, true
}

// renderSingle renders a single-item message: one finding or one program alert.
func (n *Notifier) renderSingle(ctx context.Context, dl *db.NotificationDelivery, baseURL string) (notify.Message, error) {
	snap, err := parseSnapshot(dl)
	if err != nil {
		return notify.Message{}, err
	}
	item, err := n.itemFor(ctx, snap, baseURL)
	if err != nil {
		return notify.Message{}, err
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}, nil
}

// renderBatch renders a digest message. Snapshots are parsed one by one — a broken one only skips that row,
// never taking the whole digest down with it.
//
// The returned included corresponds **strictly one-to-one** with msg.Items (the i-th delivery ↔ the i-th item).
// The correspondence is a hard requirement: the caller applies "the channel fit the first K" to mark the first K deliveries
// as delivered. If a broken snapshot is skipped here without removing that delivery from included,
// the indexes shift — the bad entry that should fail is marked delivered and a good one is judged undelivered.
// The broken ones are failed explicitly by the caller, see stepDigest.
func (n *Notifier) renderBatch(ctx context.Context, deliveries []*db.NotificationDelivery, baseURL string, windowMinutes int) (notify.Message, []*db.NotificationDelivery, error) {
	items := make([]notify.Item, 0, len(deliveries))
	included := make([]*db.NotificationDelivery, 0, len(deliveries))
	for _, dl := range deliveries {
		snap, err := parseSnapshot(dl)
		if err != nil {
			// A broken snapshot goes into neither the message nor included — the caller handles it
			// (explicitly failed rather than slipping through as "delivered").
			log.Printf("[notify] skipped an unparseable snapshot in the digest batch delivery=%d: %v", dl.ID, err)
			continue
		}
		item, err := n.itemFor(ctx, snap, baseURL)
		if err != nil {
			return notify.Message{}, nil, err
		}
		items = append(items, item)
		included = append(included, dl)
	}
	if len(items) == 0 {
		return notify.Message{}, nil, fmt.Errorf("all %d deliveries in the digest batch could not be parsed", len(deliveries))
	}
	return notify.Message{
		Items:         items,
		Batch:         true,
		WindowMinutes: windowMinutes,
		HomeURL:       baseURL,
	}, included, nil
}

// itemFor renders an event snapshot into a pushable item, resolving the asset name and detail link along the way.
func (n *Notifier) itemFor(ctx context.Context, snap notify.Snapshot, baseURL string) (notify.Item, error) {
	if notify.IsProgramEvent(snap.Kind) {
		// A program alert has no finding: no asset names to resolve and no finding page to link to.
		return notify.ProgramItem(snap, programDetailURL(baseURL, snap.ProgramID)), nil
	}
	assets, err := n.pg.NotificationAssetNames(ctx, snap.AssetIDs)
	if err != nil {
		// A failed asset-name lookup must not block the push: a missing name is far lighter than a missing notification,
		// it just costs one line in the message.
		log.Printf("[notify] resolving the asset name failed finding=%d: %v", snap.FindingID, err)
	}
	item := notify.Item{
		Kind:       snap.Kind,
		FindingID:  snap.FindingID,
		Name:       snap.Name,
		VulnClass:  snap.VulnClass,
		Severity:   snap.Severity,
		Summary:    snap.Summary,
		Assets:     assets,
		FromStatus: snap.FromStatus,
		ToStatus:   snap.ToStatus,
	}
	if baseURL != "" {
		// The detail page route is web/src/app/(main)/function/findings/detail/page.tsx;
		// it reads the finding id from the query parameter id.
		item.DetailURL = fmt.Sprintf("%s/function/findings/detail?id=%d", baseURL, snap.FindingID)
	}
	return item, nil
}

// programDetailURL is the program page a program alert links to. The route is
// web/src/app/(main)/function/programs/detail/page.tsx and reads the program id from the query
// parameter id. It is empty without a public base URL.
func programDetailURL(baseURL string, programID int64) string {
	if baseURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/function/programs/detail?id=%d", baseURL, programID)
}

// takeTokens removes **at most want** tokens from the channel bucket and returns how many it actually got.
//
// One token = one message (one HTTP request). In realtime mode the caller passes however many it needs;
// in digest mode a whole batch is one message, so pass 1.
//
// Bucket capacity is the channel's per-minute limit, refilled at a constant rate. ratePerMin<=0 means unlimited,
// returning a finite but suitably large value so a single round cannot be held hostage by unbounded backlog.
//
// The want cap is essential: without it the bucket would be drained entirely while the caller has its own per-round cap,
// so the extra tokens are both unusable and gone before the next refill — accumulated burst capacity becomes unreachable,
// and even a round with nothing to send still pays the price.
func (n *Notifier) takeTokens(channelID int64, ratePerMin, want int, now time.Time) int {
	if want <= 0 {
		return 0
	}
	if ratePerMin <= 0 {
		return min(want, notifyUnlimitedBurstPerTick)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.buckets[channelID]
	if b == nil {
		b = &notifyBucket{tokens: float64(ratePerMin), lastFill: now}
		n.buckets[channelID] = b
	}
	// Refill by real elapsed time at ratePerMin/60 per second.
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens = minF(float64(ratePerMin), b.tokens+elapsed*float64(ratePerMin)/60)
		b.lastFill = now
	}
	// Add a tiny epsilon before truncating: the token count accumulates in floating point, so refilling in two halves
	// can give 0.9999999999 from 0.5 + 0.5, and a bare int() truncates that to 0 —
	// a mathematically full bucket that yields no token. 1e-9 is far below one token, so a real shortfall is never waved through.
	take := min(int(b.tokens+1e-9), want)
	if take <= 0 {
		return 0
	}
	b.tokens -= float64(take)
	return take
}

// enabled reads the master switch.
func (n *Notifier) enabled() bool {
	return n.pg.GetBool(settingNotifyEnabled, true)
}

// publicBaseURL returns the external address for callback links with the trailing slash removed.
func (n *Notifier) publicBaseURL() string {
	v, ok, err := n.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}

// digestInterval returns the digest interval, falling back to the default when invalid or unset.
func (n *Notifier) digestInterval() time.Duration {
	v, ok, err := n.pg.GetSetting(settingNotifyDigestMinutes)
	if err != nil || !ok {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	m := 0
	if _, err := fmt.Sscanf(v, "%d", &m); err != nil || m <= 0 {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	return time.Duration(m) * time.Minute
}

// parseSnapshot parses the snapshot of the event a delivery refers to.
func parseSnapshot(dl *db.NotificationDelivery) (notify.Snapshot, error) {
	var snap notify.Snapshot
	if len(dl.Snapshot) == 0 {
		return snap, fmt.Errorf("delivery %d has an empty event snapshot", dl.ID)
	}
	if err := json.Unmarshal(dl.Snapshot, &snap); err != nil {
		return snap, fmt.Errorf("parsing the event snapshot of delivery %d failed: %w", dl.ID, err)
	}
	if snap.Kind == "" {
		// The event type comes from the event row itself; the copy in the snapshot may have been written by an older version.
		snap.Kind = dl.EventKind
	}
	return snap, nil
}

func deliveryIDs(deliveries []*db.NotificationDelivery) []int64 {
	out := make([]int64, 0, len(deliveries))
	for _, dl := range deliveries {
		out = append(out, dl.ID)
	}
	return out
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

package client

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/proto"
)

// ExpiryWarning is how long before the end of access the client starts to warn.
const ExpiryWarning = 14 * 24 * time.Hour

// Run keeps the tunnel's peers in step with the server until ctx ends or the device is
// removed. Existing connections keep working while the server is unreachable.
func Run(ctx context.Context, api *API, e *engine.Engine, every time.Duration, settings func() engine.Settings) error {
	t := time.NewTicker(every)
	defer t.Stop()
	online, expired, warned := true, false, false
	var (
		results []proto.ProbeResult // for the next sync
		known   = map[string]bool{} // probes that were started
		done    = make(chan proto.ProbeResult, proto.MaxProbes)
	)
	probing, stop := context.WithCancel(ctx)
	defer stop()
	for {
		s := settings()
		resp, err := api.Sync(ctx, e.Endpoints(), s.Offers, results)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrRejected):
			return err
		case errors.Is(err, ErrExpired):
			if !expired {
				log.Print(err)
			}
			online, expired = true, true
			// Keep asking: access returns as soon as the owner renews it.
			if err := e.Apply(proto.SyncResponse{Access: proto.Access{Restricted: true}}, s); err != nil {
				return err
			}
		case err != nil:
			if online {
				log.Printf("server unreachable, retrying: %v", err)
			}
			online = false
		default:
			if !online {
				log.Print("server reachable again")
			}
			if expired {
				log.Print("access renewed")
			}
			online, expired = true, false
			if left := time.Until(resp.Expires); !resp.Expires.IsZero() && left < ExpiryWarning {
				if !warned {
					log.Printf("access ends on %s; the owner can renew it on the server", resp.Expires.Local().Format(time.DateOnly))
				}
				warned = true
			} else {
				warned = false
			}
			if err := e.Apply(resp, s); err != nil {
				return err
			}
			results = nil
			asked := map[string]bool{}
			for _, p := range resp.Probes[:min(len(resp.Probes), proto.MaxProbes)] {
				if asked[p.ID] = true; !known[p.ID] {
					go func() {
						select {
						case done <- e.Probe(probing, p):
						case <-probing.Done():
						}
					}()
				}
			}
			known = asked
		}
		select {
		case r := <-done: // report it at once, someone is waiting
			results = append(results[max(0, len(results)-proto.MaxProbes+1):], r)
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

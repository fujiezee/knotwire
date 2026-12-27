package client

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/fujiezee/knotwire/internal/engine"
)

// Run keeps the tunnel's peers in step with the server until ctx ends or the device is
// removed. Existing connections keep working while the server is unreachable.
func Run(ctx context.Context, api *API, e *engine.Engine, every time.Duration, settings func() engine.Settings) error {
	t := time.NewTicker(every)
	defer t.Stop()
	online := true
	for {
		s := settings()
		resp, err := api.Sync(ctx, e.Endpoints(), s.Offers)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrRejected):
			return err
		case err != nil:
			if online {
				log.Printf("server unreachable, retrying: %v", err)
			}
			online = false
		default:
			if !online {
				log.Print("server reachable again")
			}
			online = true
			if err := e.Apply(resp, s); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

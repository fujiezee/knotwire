// Load measures how many devices one server can serve. Server and devices run in this process, so
// the processor time covers both and a real server needs less.
//
//	go run ./test/load --accounts 100 --devices 10 --seconds 20
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/fujiezee/knotwire/internal/client"
	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/proto"
)

func main() {
	accounts := flag.Int("accounts", 20, "accounts")
	devices := flag.Int("devices", 10, "devices in each account")
	seconds := flag.Int("seconds", 20, "how long to measure")
	every := flag.Duration("every", 5*time.Second, "time between a device's requests")
	flag.Parse()
	log.SetOutput(io.Discard)
	if err := run(*accounts, *devices, time.Duration(*seconds)*time.Second, *every); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func cpu() time.Duration {
	var r syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &r)
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

func run(accounts, devices int, length, every time.Duration) error {
	dir, err := os.MkdirTemp("", "knotwire-load-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	network := netip.MustParsePrefix("10.77.0.0/16")
	if _, err := control.Init(dir, network); err != nil {
		return err
	}
	cert, fingerprint, err := control.Certificate(dir)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := control.NewHTTPServer(dir, cert)
	defer srv.Close()
	go srv.ServeTLS(l, "", "")

	var apis []*client.API
	for a := range accounts {
		s, err := control.AddAccount(dir, fmt.Sprintf("load-%d", a), network)
		if err != nil {
			return err
		}
		for d := range devices {
			key, err := s.AddJoinKey(time.Hour)
			if err != nil {
				return err
			}
			var public [32]byte
			public[0], public[1], public[2] = byte(a), byte(a>>8), byte(d+1)
			r, err := s.Join(proto.JoinRequest{Secret: key, Name: fmt.Sprintf("device-%d", d), PublicKey: base64.StdEncoding.EncodeToString(public[:])})
			if err != nil {
				return err
			}
			api, err := client.NewAPI(l.Addr().String(), fingerprint, r.Token)
			if err != nil {
				return err
			}
			apis = append(apis, api)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), every+length)
	defer cancel()
	var mu sync.Mutex
	var times []time.Duration
	failed := 0
	warm := time.Now().Add(every) // the first requests connect
	var wg sync.WaitGroup
	for _, api := range apis {
		wg.Go(func() {
			t := time.NewTimer(rand.N(every))
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				start := time.Now()
				_, err := api.Sync(ctx, nil, nil, nil)
				if took := time.Since(start); start.After(warm) && ctx.Err() == nil {
					mu.Lock()
					times = append(times, took)
					if err != nil {
						failed++
					}
					mu.Unlock()
				}
				t.Reset(max(0, every-time.Since(start)))
			}
		})
	}
	time.Sleep(every)
	used := cpu()
	wg.Wait()
	used = cpu() - used
	if len(times) == 0 {
		return fmt.Errorf("no requests were answered")
	}
	slices.Sort(times)
	at := func(p float64) time.Duration {
		return times[int(p*float64(len(times)-1))].Round(100 * time.Microsecond)
	}
	fmt.Printf("%d accounts, %d devices: %.0f requests/s, failed %d, median %v, 99%% %v, processor %.0f%% of one core\n",
		accounts, len(apis), float64(len(times))/length.Seconds(), failed, at(.5), at(.99), 100*used.Seconds()/length.Seconds())
	return nil
}

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"log"
	"sync"
	"time"

	"mcp-bridge/internal/core"
)

const (
	catalogInterval       = time.Hour
	defaultHealthInterval = time.Minute
	dispatchTick          = 5 * time.Second
	// The gateway's shorter deadlines leave time to persist a result.
	catalogTimeout             = 65 * time.Second
	healthTimeout              = 30 * time.Second
	checkParallel              = 4
	incomingDCRCleanupInterval = time.Hour
	incomingDCRCleanupTimeout  = 5 * time.Second
)

func runIncomingDCRCleanup(ctx context.Context, cleanup func(context.Context) error) {
	ticker := time.NewTicker(incomingDCRCleanupInterval)
	defer ticker.Stop()
	runIncomingDCRCleanupTicks(ctx, ticker.C, cleanup)
}

func runIncomingDCRCleanupTicks(ctx context.Context, ticks <-chan time.Time, cleanup func(context.Context) error) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok || ctx.Err() != nil {
				return
			}
			call, cancel := context.WithTimeout(ctx, incomingDCRCleanupTimeout)
			err := cleanup(call)
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Print("mcp-bridge: failed to clean up expired DCR registrations")
			}
		}
	}
}

type targetCheck func(context.Context, string, string) error

// serializeCatalogRefresh shares one in-flight refresh per upstream between
// the cabinet and the runner. The next refresh reads the configuration after
// the previous refresh has finished writing its result.
func serializeCatalogRefresh(refresh targetCheck) targetCheck {
	var mu sync.Mutex
	running := make(map[core.Target]chan struct{})
	return func(ctx context.Context, owner, id string) error {
		target := core.Target{Owner: owner, ID: id}
		done := make(chan struct{})
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			mu.Lock()
			earlier, busy := running[target]
			if !busy {
				running[target] = done
			}
			mu.Unlock()
			if !busy {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-earlier:
			}
		}
		defer func() {
			mu.Lock()
			delete(running, target)
			close(done)
			mu.Unlock()
		}()
		return refresh(ctx, owner, id)
	}
}

func runTargetChecks(ctx context.Context, db *core.Core, interval, timeout time.Duration, check targetCheck) {
	previous := time.Now()
	ticker := time.NewTicker(dispatchTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			scan, cancel := context.WithTimeout(ctx, dispatchTick)
			targets, err := db.ListTargets(scan)
			cancel()
			if err != nil {
				if ctx.Err() == nil {
					log.Print("mcp-bridge: failed to list scheduled targets")
				}
				continue
			}
			// Wait for the batch before looking for more work. If execution
			// falls behind, the next scan dispatches each due target once.
			runDueChecks(ctx, targets, interval, timeout, previous, now, check)
			previous = now
		}
	}
}

func runDueChecks(ctx context.Context, targets []core.Target, interval, timeout time.Duration, start, end time.Time, check targetCheck) {
	var tasks sync.WaitGroup
	defer tasks.Wait()
	permits := make(chan struct{}, checkParallel)
	for _, target := range targets {
		if ctx.Err() != nil {
			return
		}
		if nextCheck(target, start, interval).After(end) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case permits <- struct{}{}:
		}
		tasks.Go(func() {
			defer func() { <-permits }()
			call, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if call.Err() == nil {
				_ = check(call, target.Owner, target.ID)
			}
		})
	}
}

func nextCheck(target core.Target, start time.Time, interval time.Duration) time.Time {
	hash := sha256.Sum256([]byte(target.ID))
	offset := time.Duration(binary.BigEndian.Uint64(hash[:8]) % uint64(interval))
	due := start.Truncate(interval).Add(offset)
	if !due.After(start) {
		due = due.Add(interval)
	}
	return due
}

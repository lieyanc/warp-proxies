package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// RFC 8305's recommended head start for the first TCP connection attempt.
const tcpFallbackDelay = 250 * time.Millisecond

type stackDialFunc func(context.Context, string, netip.AddrPort) (net.Conn, error)

// Prefer a second address family when available. On single-stack hosts give
// the next address a chance too. Keep at most two simultaneous TCP attempts.
func dialResolved(ctx context.Context, network string, ips []netip.Addr, port uint16, dial stackDialFunc) (net.Conn, error) {
	split := 0
	for split < len(ips) && ips[split].Is4() {
		split++
	}
	switch network {
	case "tcp4", "udp4":
		ips = ips[:split]
	case "tcp6", "udp6":
		ips = ips[split:]
	}
	if len(ips) == 0 {
		return nil, errors.New("no address for " + network)
	}
	if len(ips) > 1 && (network == "tcp" || network == "tcp4" || network == "tcp6") {
		if network != "tcp" || split == 0 || split == len(ips) {
			split = 1
		}
		return dial.raceTCP(ctx, network, ips[:split], ips[split:], port)
	}
	return dial.serial(ctx, network, ips, port)
}

func (dial stackDialFunc) serial(ctx context.Context, network string, ips []netip.Addr, port uint16) (net.Conn, error) {
	var lastErr error
	for i, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if remaining := len(ips) - i; remaining > 1 {
			budget := 5 * time.Second
			if deadline, ok := ctx.Deadline(); ok {
				// Divide short probe deadlines across the remaining addresses.
				budget = min(budget, max(tcpFallbackDelay, time.Until(deadline)/time.Duration(remaining)))
			}
			attemptCtx, cancel = context.WithTimeout(ctx, budget)
		}
		conn, err := dial(attemptCtx, network, netip.AddrPortFrom(ip, port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (dial stackDialFunc) raceTCP(ctx context.Context, network string, primary, alternate []netip.Addr, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	// Only transfer ownership to a waiting caller. If two dials connect
	// together, the second must close its socket when the first wins.
	results := make(chan result)
	run := func(ips []netip.Addr) {
		conn, err := dial.serial(ctx, network, ips, port)
		select {
		case results <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
	go run(primary)
	timer := time.NewTimer(tcpFallbackDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case first := <-results:
		if first.err == nil {
			return first.conn, nil
		}
		return dial.serial(ctx, network, alternate, port)
	case <-timer.C:
		go run(alternate)
	}

	var firstErr error
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-results:
			if r.err == nil {
				return r.conn, nil
			}
			if firstErr != nil {
				return nil, errors.Join(firstErr, r.err)
			}
			firstErr = r.err
		}
	}
}

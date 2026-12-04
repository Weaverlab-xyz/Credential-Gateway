package broker

import "context"

// ctxMutex is a mutex whose waiters can give up. A secret's entry is locked for the whole of a fetch
// (that is what makes concurrent requests for one secret share a single read of the Safe), so with a
// plain sync.Mutex a Safe that hangs would hold every other caller of that secret for as long as the
// fetch takes, however short their own deadlines are. LockCtx lets them leave when their context ends.
type ctxMutex struct{ ch chan struct{} }

// Lock blocks until the mutex is free.
func (m *ctxMutex) Lock() { m.ch <- struct{}{} }

// Unlock releases the mutex.
func (m *ctxMutex) Unlock() { <-m.ch }

// LockCtx locks the mutex, or returns ctx's error if the context ends first.
func (m *ctxMutex) LockCtx(ctx context.Context) error {
	select {
	case m.ch <- struct{}{}:
		return nil
	default:
	}
	select {
	case m.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newCtxMutex() ctxMutex { return ctxMutex{ch: make(chan struct{}, 1)} }

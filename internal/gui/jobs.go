package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/types"
)

// JobStatus enumerates lifecycle states of an asynchronous GUI download task.
type JobStatus string

const (
	JobRunning     JobStatus = "running"
	JobCompleted   JobStatus = "completed"
	JobQuarantined JobStatus = "quarantined"
	JobFailed      JobStatus = "failed"
	JobCanceled    JobStatus = "canceled"
)

// Verdict badge constants surfaced to the Web GUI and SSE event stream.
const (
	BadgeRunning            = "RUNNING"
	BadgeVerifiedPass       = "VERIFIED PASS"
	BadgeUnverifiedAllowed  = "UNVERIFIED ALLOWED"
	BadgeHashMismatch       = "HASH MISMATCH · QUARANTINED"
	BadgeHumanChallenge     = "HUMAN VERIFICATION REQUIRED"
	BadgeUnverifiedBlocked  = "BLOCKED · NO TRUSTED HASH"
	BadgeCanceled           = "CANCELED"
	BadgeFailed             = "FAILED"
)

// JobSnapshot represents an immutable, thread-safe view of a download job for JSON/SSE delivery.
type JobSnapshot struct {
	ID          string                 `json:"id"`
	Input       string                 `json:"input"`
	Status      JobStatus              `json:"status"`
	Badge       string                 `json:"badge"`
	Progress    types.DownloadProgress `json:"progress"`
	Result      *types.DownloadResult  `json:"result,omitempty"`
	Error       string                 `json:"error,omitempty"`
	ExitCode    int                    `json:"exit_code"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
	CompletedAt *time.Time             `json:"completed_at,omitempty"`
}

func cloneProgress(p types.DownloadProgress) types.DownloadProgress {
	cp := p
	cp.RouteUsed = types.RedactURL(p.RouteUsed)
	if p.Chunks != nil {
		cp.Chunks = make([]types.ChunkState, len(p.Chunks))
		copy(cp.Chunks, p.Chunks)
	}
	return cp
}

func redactResolveResult(r types.ResolveResult) types.ResolveResult {
	cp := r
	cp.OriginURL = types.RedactURL(r.OriginURL)
	if r.Candidates != nil {
		cp.Candidates = make([]types.LinkCandidate, len(r.Candidates))
		for i, c := range r.Candidates {
			c.URL = types.RedactURL(c.URL)
			c.ViaProxy = types.RedactURL(c.ViaProxy)
			cp.Candidates[i] = c
		}
	}
	if r.Checksum != nil {
		cs := *r.Checksum
		cs.SourceURL = types.RedactURL(cs.SourceURL)
		cp.Checksum = &cs
	}
	if r.Warnings != nil {
		cp.Warnings = append([]string(nil), r.Warnings...)
	}
	if r.Challenge != nil {
		ch := *r.Challenge
		cp.Challenge = &ch
	}
	return cp
}

func cloneDownloadResult(res *types.DownloadResult) *types.DownloadResult {
	if res == nil {
		return nil
	}
	cp := *res
	cp.RouteUsed = types.RedactURL(res.RouteUsed)
	cp.Resolve = redactResolveResult(res.Resolve)
	return &cp
}

func (j JobSnapshot) clone() JobSnapshot {
	cp := j
	cp.Progress = cloneProgress(j.Progress)
	cp.Result = cloneDownloadResult(j.Result)
	if j.CompletedAt != nil {
		t := *j.CompletedAt
		cp.CompletedAt = &t
	}
	return cp
}

type managedJob struct {
	mu       sync.RWMutex
	snapshot JobSnapshot
	cancel   context.CancelFunc
}

func (mj *managedJob) getSnapshot() JobSnapshot {
	mj.mu.RLock()
	defer mj.mu.RUnlock()
	return mj.snapshot.clone()
}

type sseMessage struct {
	Event string
	Data  []byte
}

type sseBroker struct {
	mu      sync.RWMutex
	clients map[chan sseMessage]struct{}
}

func newSSEBroker() *sseBroker {
	return &sseBroker{
		clients: make(map[chan sseMessage]struct{}),
	}
}

func (b *sseBroker) subscribe() chan sseMessage {
	ch := make(chan sseMessage, 64)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *sseBroker) unsubscribe(ch chan sseMessage) {
	b.mu.Lock()
	delete(b.clients, ch)
	b.mu.Unlock()
}

func (b *sseBroker) publish(event string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := sseMessage{Event: event, Data: raw}

	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.clients {
		select {
		case ch <- msg:
		default:
			// Drop oldest buffered tick on slow consumer so download workers never stall.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- msg:
			default:
			}
		}
	}
}

type jobManager struct {
	mu     sync.RWMutex
	seq    atomic.Uint64
	jobs   map[string]*managedJob
	broker *sseBroker
}

func newJobManager(broker *sseBroker) *jobManager {
	return &jobManager{
		jobs:   make(map[string]*managedJob),
		broker: broker,
	}
}

func (m *jobManager) list() []JobSnapshot {
	m.mu.RLock()
	entries := make([]*managedJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		entries = append(entries, j)
	}
	m.mu.RUnlock()

	out := make([]JobSnapshot, 0, len(entries))
	for _, j := range entries {
		out = append(out, j.getSnapshot())
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].CreatedAt.Equal(out[k].CreatedAt) {
			return out[i].ID > out[k].ID
		}
		return out[i].CreatedAt.After(out[k].CreatedAt)
	})
	return out
}

func (m *jobManager) get(id string) (JobSnapshot, bool) {
	m.mu.RLock()
	mj, ok := m.jobs[id]
	m.mu.RUnlock()
	if !ok {
		return JobSnapshot{}, false
	}
	return mj.getSnapshot(), true
}

func (m *jobManager) cancelJob(id string) (JobSnapshot, bool) {
	m.mu.RLock()
	mj, ok := m.jobs[id]
	m.mu.RUnlock()
	if !ok {
		return JobSnapshot{}, false
	}

	mj.mu.Lock()
	cancelFn := mj.cancel
	if mj.snapshot.Status == JobRunning {
		now := time.Now().UTC()
		mj.snapshot.Status = JobCanceled
		mj.snapshot.Badge = BadgeCanceled
		mj.snapshot.Progress.Phase = types.PhaseFailed
		mj.snapshot.Error = "canceled by user"
		mj.snapshot.ExitCode = types.ExitGeneralErr
		mj.snapshot.UpdatedAt = now
		mj.snapshot.CompletedAt = &now
	}
	snap := mj.snapshot.clone()
	mj.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	m.broker.publish("job_update", snap)
	return snap, true
}

func (m *jobManager) cancelAll() {
	m.mu.RLock()
	entries := make([]*managedJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		entries = append(entries, j)
	}
	m.mu.RUnlock()

	for _, mj := range entries {
		mj.mu.RLock()
		cancelFn := mj.cancel
		mj.mu.RUnlock()
		if cancelFn != nil {
			cancelFn()
		}
	}
}

func (m *jobManager) startDownload(baseCtx context.Context, eng types.Engine, opts types.DownloadOptions) JobSnapshot {
	seq := m.seq.Add(1)
	now := time.Now().UTC()
	jobID := fmt.Sprintf("job-%d-%04d", now.UnixMilli(), seq)

	jobCtx, cancel := context.WithCancel(baseCtx)
	initial := JobSnapshot{
		ID:     jobID,
		Input:  opts.Input,
		Status: JobRunning,
		Badge:  BadgeRunning,
		Progress: types.DownloadProgress{
			Phase: types.PhaseResolving,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	mj := &managedJob{
		snapshot: initial,
		cancel:   cancel,
	}

	m.mu.Lock()
	m.jobs[jobID] = mj
	m.mu.Unlock()

	initSnap := mj.getSnapshot()
	m.broker.publish("job_update", initSnap)

	userProgress := opts.ProgressFn
	opts.ProgressFn = func(p types.DownloadProgress) {
		if userProgress != nil {
			userProgress(p)
		}
		mj.mu.Lock()
		if mj.snapshot.Status == JobCanceled {
			mj.mu.Unlock()
			return
		}
		mj.snapshot.Progress = cloneProgress(p)
		mj.snapshot.UpdatedAt = time.Now().UTC()
		snap := mj.snapshot.clone()
		mj.mu.Unlock()

		m.broker.publish("job_update", snap)
	}

	go func() {
		defer cancel()
		res, err := eng.Download(jobCtx, opts)

		doneAt := time.Now().UTC()
		mj.mu.Lock()
		// Preserve explicit user cancellation state if cancelJob already marked it.
		if mj.snapshot.Status == JobCanceled {
			snap := mj.snapshot.clone()
			mj.mu.Unlock()
			m.broker.publish("job_done", snap)
			return
		}

		mj.snapshot.UpdatedAt = doneAt
		mj.snapshot.CompletedAt = &doneAt
		mj.snapshot.Result = cloneDownloadResult(res)
		if res != nil {
			if mj.snapshot.Progress.FileName == "" {
				mj.snapshot.Progress.FileName = res.Resolve.FileName
			}
			if res.BytesWritten > 0 {
				mj.snapshot.Progress.DownloadedBytes = res.BytesWritten
				if mj.snapshot.Progress.TotalBytes == 0 {
					mj.snapshot.Progress.TotalBytes = res.BytesWritten
				}
			}
			if res.RouteUsed != "" {
				mj.snapshot.Progress.RouteUsed = types.RedactURL(res.RouteUsed)
			}
		}

		isHashMismatch := errors.Is(err, types.ErrHashMismatch) ||
			(res != nil && !res.Verify.Passed && !res.Verify.UnverifiedAllowed && res.Verify.ExpectedHex != "")

		switch {
		case isHashMismatch:
			mj.snapshot.Status = JobQuarantined
			mj.snapshot.Badge = BadgeHashMismatch
			mj.snapshot.Progress.Phase = types.PhaseQuarantined
			mj.snapshot.ExitCode = types.ExitHashMismatch
			if err != nil {
				mj.snapshot.Error = err.Error()
			} else {
				mj.snapshot.Error = types.ErrHashMismatch.Error()
			}

		case errors.Is(err, context.Canceled):
			mj.snapshot.Status = JobCanceled
			mj.snapshot.Badge = BadgeCanceled
			mj.snapshot.Progress.Phase = types.PhaseFailed
			mj.snapshot.ExitCode = types.ExitGeneralErr
			mj.snapshot.Error = err.Error()

		case err != nil:
			mj.snapshot.Status = JobFailed
			mj.snapshot.Progress.Phase = types.PhaseFailed
			mj.snapshot.ExitCode = types.ExitCodeForError(err)
			mj.snapshot.Error = err.Error()
			switch {
			case errors.Is(err, types.ErrHumanVerificationRequired):
				mj.snapshot.Badge = BadgeHumanChallenge
			case errors.Is(err, types.ErrMissingTrustedChecksum):
				mj.snapshot.Badge = BadgeUnverifiedBlocked
			default:
				mj.snapshot.Badge = BadgeFailed
			}

		default:
			mj.snapshot.Status = JobCompleted
			mj.snapshot.Progress.Phase = types.PhaseCompleted
			mj.snapshot.ExitCode = types.ExitOK
			if res != nil && res.Verify.UnverifiedAllowed && !res.Verify.Passed {
				mj.snapshot.Badge = BadgeUnverifiedAllowed
			} else {
				mj.snapshot.Badge = BadgeVerifiedPass
			}
		}

		finalSnap := mj.snapshot.clone()
		mj.mu.Unlock()

		m.broker.publish("job_update", finalSnap)
		m.broker.publish("job_done", finalSnap)
	}()

	return initSnap
}

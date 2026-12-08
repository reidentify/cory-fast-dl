// Package downloader implements multi-threaded HTTP Range segmented downloading, crash-safe
// .part + .part.meta.json resume, automatic single-stream fallback on non-206 servers,
// mandatory verify-before-commit staging, and anti-poisoning quarantine isolation.
package downloader

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/resolver"
	"github.com/reidentify/cory-fast-dl/pkg/transport"
	"github.com/reidentify/cory-fast-dl/pkg/types"
	"github.com/reidentify/cory-fast-dl/pkg/verifier"
)

const (
	ioBufferSize             = 32 * 1024        // 32 KiB per read/write syscall
	metaCheckpointBytes      = 256 * 1024       // Atomically persist .part.meta.json every 256 KiB per chunk
	progressThrottleInterval = 40 * time.Millisecond
	speedWindowDuration      = 3 * time.Second
	userAgentHeader          = "cory-fast-dl/1.0"
)

// Options configures optional transport and resolver dependencies for Downloader.
type Options struct {
	ClientFactory transport.ClientFactory
	Resolver      *resolver.Resolver
}

// Downloader executes staged segmented downloads with fail-closed integrity verification.
type Downloader struct {
	clientFactory transport.ClientFactory
	resolver      *resolver.Resolver
}

// New creates a Downloader with production defaults applied to omitted Options.
func New(opts Options) *Downloader {
	cf := opts.ClientFactory
	if cf == nil {
		cf = transport.NewHTTPClient
	}
	res := opts.Resolver
	if res == nil {
		res = resolver.New(resolver.Options{ClientFactory: cf})
	}
	return &Downloader{
		clientFactory: cf,
		resolver:      res,
	}
}

// Download resolves opts.Input and executes a verified download using Downloader's default settings.
func Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	return New(Options{}).Download(ctx, opts)
}

// Download resolves opts.Input and transfers the payload through the selected route into staging
// (<final>.part), verifying cryptographic integrity before atomically committing <final>.
func (d *Downloader) Download(ctx context.Context, opts types.DownloadOptions) (*types.DownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(opts.Input) == "" {
		return nil, errors.New("downloader: empty input")
	}

	route := types.RouteConfig{
		ID:   "direct",
		Name: "Direct Connection",
		Kind: types.RouteDirect,
	}
	preferredProxy := ""
	if opts.Route != nil {
		route = *opts.Route
		if route.Kind == types.RouteProxy {
			preferredProxy = route.ProxyURL
		}
	}

	emitProgress(opts.ProgressFn, types.DownloadProgress{
		Phase:     types.PhaseResolving,
		RouteUsed: routeDisplayLabel(route),
	})

	resolved, err := d.resolver.Resolve(ctx, types.ResolveRequest{
		Input:          opts.Input,
		PreferredProxy: preferredProxy,
	})
	if err != nil {
		emitProgress(opts.ProgressFn, types.DownloadProgress{
			Phase:     types.PhaseFailed,
			RouteUsed: routeDisplayLabel(route),
		})
		return nil, err
	}

	return d.DownloadResolved(ctx, resolved, route, opts)
}

// DownloadResolved executes staged transfer, verification, atomic rename, or quarantine
// for an already-resolved target over route.
func (d *Downloader) DownloadResolved(
	ctx context.Context,
	resolved *types.ResolveResult,
	route types.RouteConfig,
	opts types.DownloadOptions,
) (*types.DownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if resolved == nil || strings.TrimSpace(resolved.OriginURL) == "" {
		return nil, errors.New("downloader: nil or empty ResolveResult")
	}

	startWall := time.Now()

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = types.DefaultConcurrency
	}
	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = types.DefaultChunkSize
	}
	quarantinePolicy := opts.Quarantine
	if quarantinePolicy != types.QuarantineIsolate && quarantinePolicy != types.QuarantineDelete {
		quarantinePolicy = types.QuarantineIsolate
	}

	effectiveChecksum := resolved.Checksum
	if opts.ExpectedChecksum != nil {
		effectiveChecksum = opts.ExpectedChecksum
	}

	routeLabel := routeDisplayLabel(route)

	// Mandatory fail-closed security gate BEFORE touching network or disk:
	// Untrusted mirrors and unverified downloads are strictly blocked unless a trusted checksum
	// anchor exists or AllowUnverified is explicitly enabled.
	if (effectiveChecksum == nil || !effectiveChecksum.IsTrusted()) && !opts.AllowUnverified {
		emitProgress(opts.ProgressFn, types.DownloadProgress{
			Phase:      types.PhaseFailed,
			FileName:   resolved.FileName,
			TotalBytes: resolved.FileSize,
			RouteUsed:  routeLabel,
		})
		return nil, types.ErrMissingTrustedChecksum
	}

	finalPath, err := resolveFinalOutputPath(opts.OutputPath, opts.OutputDir, resolved.FileName)
	if err != nil {
		return nil, err
	}
	destDir := filepath.Dir(finalPath)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, fmt.Errorf("downloader: create destination directory %q: %w", destDir, err)
	}

	partPath := finalPath + ".part"
	metaPath := finalPath + ".part.meta.json"
	actualURL := transport.ResolveRouteURL(route, resolved.OriginURL)

	// Timeout == 0 allows arbitrarily long body transfers controlled by ctx while bounding Dial/TLS/Header phases.
	client, err := d.clientFactory(route, 0)
	if err != nil {
		emitProgress(opts.ProgressFn, types.DownloadProgress{
			Phase:     types.PhaseFailed,
			FileName:  resolved.FileName,
			RouteUsed: routeLabel,
		})
		return nil, err
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	speed := newSpeedTracker()
	var resumed bool
	var sessionBytes int64

	useSegmented := resolved.AcceptRanges && resolved.FileSize > 0 && (concurrency > 1 || (opts.Resume && fileExists(metaPath)))

	if useSegmented {
		var fallbackSingle bool
		resumed, sessionBytes, fallbackSingle, err = d.downloadSegmented(
			ctx,
			client,
			resolved,
			actualURL,
			partPath,
			metaPath,
			concurrency,
			chunkSize,
			opts.Resume,
			effectiveChecksum,
			routeLabel,
			speed,
			opts.ProgressFn,
		)
		if fallbackSingle && err == nil {
			resumed = false
			sessionBytes, err = d.downloadSingleStream(
				ctx,
				client,
				resolved,
				actualURL,
				partPath,
				metaPath,
				routeLabel,
				speed,
				opts.ProgressFn,
			)
		}
	} else {
		sessionBytes, err = d.downloadSingleStream(
			ctx,
			client,
			resolved,
			actualURL,
			partPath,
			metaPath,
			routeLabel,
			speed,
			opts.ProgressFn,
		)
	}

	if err != nil {
		emitProgress(opts.ProgressFn, types.DownloadProgress{
			Phase:      types.PhaseFailed,
			FileName:   resolved.FileName,
			TotalBytes: resolved.FileSize,
			RouteUsed:  routeLabel,
		})
		return nil, err
	}

	partInfo, err := os.Stat(partPath)
	if err != nil {
		return nil, fmt.Errorf("downloader: stat staged file %q: %w", partPath, err)
	}
	partSize := partInfo.Size()

	// PhaseVerifying: Mandatory cryptographic verification BEFORE finalPath is ever created!
	emitProgress(opts.ProgressFn, types.DownloadProgress{
		Phase:           types.PhaseVerifying,
		FileName:        resolved.FileName,
		DownloadedBytes: partSize,
		TotalBytes:      partSize,
		SpeedMBps:       speed.CurrentMBps(),
		ETASeconds:      0,
		RouteUsed:       routeLabel,
	})

	// Defense-in-depth mirror invariant check.
	if route.Kind == types.RouteMirror && (effectiveChecksum == nil || !effectiveChecksum.IsTrusted()) && !opts.AllowUnverified {
		emitProgress(opts.ProgressFn, types.DownloadProgress{
			Phase:     types.PhaseFailed,
			FileName:  resolved.FileName,
			RouteUsed: routeLabel,
		})
		return nil, types.ErrMissingTrustedChecksum
	}

	verifyRes, verifyErr := verifier.VerifyFile(ctx, partPath, effectiveChecksum, opts.AllowUnverified)

	elapsed := time.Since(startWall)
	durationMs := elapsed.Milliseconds()
	if durationMs <= 0 {
		durationMs = 1
	}
	avgSpeedMBps := 0.0
	if sessionBytes > 0 {
		sec := elapsed.Seconds()
		if sec < 0.0001 {
			sec = 0.0001
		}
		avgSpeedMBps = float64(sessionBytes) / (1024.0 * 1024.0) / sec
	}

	if verifyErr != nil {
		if errors.Is(verifyErr, types.ErrHashMismatch) {
			// Red-Alert Anti-Poisoning Interception: NEVER expose finalPath; isolate or delete .part.
			_ = os.Remove(metaPath)

			forensics := types.QuarantineForensics{
				IncidentAt:    time.Now().UTC(),
				FileName:      resolved.FileName,
				OriginURL:     resolved.OriginURL,
				DownloadURL:   actualURL,
				Route:         route.Redacted(),
				BytesReceived: partSize,
			}
			if verifyRes != nil {
				forensics.Algo = verifyRes.Algo
				forensics.ExpectedHex = verifyRes.ExpectedHex
				forensics.ActualHex = verifyRes.ActualHex
				forensics.ActualSHA256 = verifyRes.ActualSHA256
				forensics.ChecksumOrigin = verifyRes.VerifiedSource
			}

			qPath, fPath, qErr := verifier.QuarantineBadFile(partPath, destDir, resolved.FileName, quarantinePolicy, forensics)
			if verifyRes == nil {
				verifyRes = &types.VerifyResult{Passed: false}
			}
			verifyRes.QuarantinedPath = qPath
			verifyRes.ForensicsPath = fPath

			emitProgress(opts.ProgressFn, types.DownloadProgress{
				Phase:           types.PhaseQuarantined,
				FileName:        resolved.FileName,
				DownloadedBytes: partSize,
				TotalBytes:      partSize,
				RouteUsed:       routeLabel,
			})

			if qErr != nil {
				return &types.DownloadResult{
					Resolve:      *resolved,
					BytesWritten: partSize,
					DurationMs:   durationMs,
					AvgSpeedMBps: avgSpeedMBps,
					RouteUsed:    routeLabel,
					Resumed:      resumed,
					Verify:       *verifyRes,
				}, errors.Join(verifyErr, qErr)
			}

			return &types.DownloadResult{
				Resolve:      *resolved,
				BytesWritten: partSize,
				DurationMs:   durationMs,
				AvgSpeedMBps: avgSpeedMBps,
				RouteUsed:    routeLabel,
				Resumed:      resumed,
				Verify:       *verifyRes,
			}, verifyErr
		}

		emitProgress(opts.ProgressFn, types.DownloadProgress{
			Phase:     types.PhaseFailed,
			FileName:  resolved.FileName,
			RouteUsed: routeLabel,
		})
		return nil, verifyErr
	}

	// Cryptographic verification succeeded: atomically commit .part -> finalPath and clean up .meta.json!
	if err := os.Rename(partPath, finalPath); err != nil {
		return nil, fmt.Errorf("downloader: commit verified file %q -> %q: %w", partPath, finalPath, err)
	}
	_ = os.Remove(metaPath)

	emitProgress(opts.ProgressFn, types.DownloadProgress{
		Phase:           types.PhaseCompleted,
		FileName:        resolved.FileName,
		DownloadedBytes: partSize,
		TotalBytes:      partSize,
		SpeedMBps:       avgSpeedMBps,
		ETASeconds:      0,
		RouteUsed:       routeLabel,
	})

	return &types.DownloadResult{
		Resolve:      *resolved,
		FinalPath:    finalPath,
		BytesWritten: partSize,
		DurationMs:   durationMs,
		AvgSpeedMBps: avgSpeedMBps,
		RouteUsed:    routeLabel,
		Resumed:      resumed,
		Verify:       *verifyRes,
	}, nil
}

func (d *Downloader) downloadSegmented(
	ctx context.Context,
	client *http.Client,
	resolved *types.ResolveResult,
	actualURL string,
	partPath string,
	metaPath string,
	concurrency int,
	chunkSize int64,
	allowResume bool,
	checksum *types.ChecksumSpec,
	routeLabel string,
	speed *speedTracker,
	progressFn func(types.DownloadProgress),
) (resumed bool, sessionBytes int64, fallbackSingle bool, err error) {
	totalBytes := resolved.FileSize

	var meta *types.PartMetadata
	var partFile *os.File

	if allowResume {
		if loadedMeta, ok := tryLoadValidResumeMeta(partPath, metaPath, totalBytes, resolved.ETag); ok {
			f, openErr := os.OpenFile(partPath, os.O_RDWR, 0o600)
			if openErr == nil {
				partFile = f
				meta = loadedMeta
				meta.ActualURL = types.RedactURL(actualURL)
				for i := range meta.Chunks {
					if meta.Chunks[i].Downloaded > 0 {
						resumed = true
					}
					if meta.Chunks[i].Downloaded >= (meta.Chunks[i].End - meta.Chunks[i].Start + 1) {
						meta.Chunks[i].Downloaded = meta.Chunks[i].End - meta.Chunks[i].Start + 1
						meta.Chunks[i].Done = true
					} else {
						meta.Chunks[i].Done = false
					}
				}
			}
		}
	}

	if partFile == nil {
		_ = os.Remove(metaPath)
		f, createErr := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if createErr != nil {
			return false, 0, false, fmt.Errorf("downloader: create staging file %q: %w", partPath, createErr)
		}
		if truncErr := f.Truncate(totalBytes); truncErr != nil {
			_ = f.Close()
			return false, 0, false, fmt.Errorf("downloader: allocate staging file %q (%d bytes): %w", partPath, totalBytes, truncErr)
		}
		partFile = f

		chunks, effChunkSize := buildChunks(totalBytes, chunkSize, concurrency)
		meta = &types.PartMetadata{
			OriginURL:    types.RedactURL(resolved.OriginURL),
			ActualURL:    types.RedactURL(actualURL),
			FileName:     resolved.FileName,
			TotalBytes:   totalBytes,
			ETag:         resolved.ETag,
			AcceptRanges: true,
			ChunkSize:    effChunkSize,
			Chunks:       chunks,
			Checksum:     checksum,
			UpdatedAt:    time.Now().UTC(),
		}
		if saveErr := savePartMetaAtomic(metaPath, meta); saveErr != nil {
			_ = partFile.Close()
			return false, 0, false, saveErr
		}
	}

	var metaMu sync.Mutex
	var lastProgressNano atomic.Int64
	var sessionCounter atomic.Int64
	var fallbackFlag atomic.Bool

	snapshotProgress := func(force bool) {
		if progressFn == nil {
			return
		}
		now := time.Now().UnixNano()
		if !force {
			prev := lastProgressNano.Load()
			if now-prev < int64(progressThrottleInterval) {
				return
			}
			if !lastProgressNano.CompareAndSwap(prev, now) {
				return
			}
		} else {
			lastProgressNano.Store(now)
		}

		metaMu.Lock()
		chunksCopy := make([]types.ChunkState, len(meta.Chunks))
		copy(chunksCopy, meta.Chunks)
		var downloadedTotal int64
		for _, c := range chunksCopy {
			downloadedTotal += c.Downloaded
		}
		metaMu.Unlock()

		mbps := speed.CurrentMBps()
		eta := 0.0
		if mbps > 0 && totalBytes > downloadedTotal {
			eta = float64(totalBytes-downloadedTotal) / (mbps * 1024.0 * 1024.0)
		}

		emitProgress(progressFn, types.DownloadProgress{
			Phase:           types.PhaseDownloading,
			FileName:        resolved.FileName,
			DownloadedBytes: downloadedTotal,
			TotalBytes:      totalBytes,
			SpeedMBps:       mbps,
			ETASeconds:      eta,
			RouteUsed:       routeLabel,
			Chunks:          chunksCopy,
		})
	}

	persistMetaLocked := func() error {
		cp := *meta
		cp.UpdatedAt = time.Now().UTC()
		cp.Chunks = make([]types.ChunkState, len(meta.Chunks))
		copy(cp.Chunks, meta.Chunks)
		return savePartMetaAtomic(metaPath, &cp)
	}

	snapshotProgress(true)

	segCtx, segCancel := context.WithCancel(ctx)
	defer segCancel()

	workCh := make(chan int, len(meta.Chunks))
	for i := range meta.Chunks {
		if !meta.Chunks[i].Done {
			workCh <- i
		}
	}
	close(workCh)

	numWorkers := concurrency
	if numWorkers > len(meta.Chunks) {
		numWorkers = len(meta.Chunks)
	}
	if numWorkers < 1 {
		numWorkers = 1
	}

	var errOnce sync.Once
	var firstErr error
	recordErr := func(e error) {
		if e == nil {
			return
		}
		errOnce.Do(func() {
			firstErr = e
			segCancel()
		})
	}

	var wg sync.WaitGroup
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, ioBufferSize)

			for chunkIdx := range workCh {
				if segCtx.Err() != nil {
					return
				}

				metaMu.Lock()
				cs := meta.Chunks[chunkIdx]
				metaMu.Unlock()

				chunkLen := cs.End - cs.Start + 1
				if cs.Done || cs.Downloaded >= chunkLen {
					continue
				}

				rangeStart := cs.Start + cs.Downloaded
				rangeEnd := cs.End

				req, reqErr := http.NewRequestWithContext(segCtx, http.MethodGet, actualURL, nil)
				if reqErr != nil {
					recordErr(reqErr)
					return
				}
				req.Header.Set("User-Agent", userAgentHeader)
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", rangeStart, rangeEnd))

				resp, doErr := client.Do(req)
				if doErr != nil {
					recordErr(fmt.Errorf("downloader: chunk %d request failed: %w", chunkIdx, doErr))
					return
				}

				// If a defective mirror ignores Range and responds 200 OK instead of 206 Partial Content,
				// abort all segmented workers BEFORE writing a single byte at the wrong offset, and
				// seamlessly trigger single-stream fallback once wg.Wait() completes!
				if resp.StatusCode == http.StatusOK {
					_ = resp.Body.Close()
					fallbackFlag.Store(true)
					segCancel()
					return
				}

				if resp.StatusCode != http.StatusPartialContent {
					sample, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
					_ = resp.Body.Close()
					if cType, challenged := resolver.DetectBotChallenge(resp.StatusCode, resp.Header, sample); challenged {
						recordErr(&resolver.BotChallengeError{
							Warning: types.BotChallengeWarning{
								Site:          actualURL,
								TriggerURL:    types.RedactURL(actualURL),
								StatusCode:    resp.StatusCode,
								ChallengeType: cType,
								Message:       "download target triggered human verification gate; automated bypass is prohibited",
							},
						})
						return
					}
					recordErr(fmt.Errorf("downloader: chunk %d expected HTTP 206 Partial Content, got HTTP %d", chunkIdx, resp.StatusCode))
					return
				}

				remaining := rangeEnd - rangeStart + 1
				writeOffset := rangeStart
				var unsavedBytes int64

				readLoopErr := func() error {
					defer func() { _ = resp.Body.Close() }()
					for remaining > 0 {
						if segCtx.Err() != nil {
							return segCtx.Err()
						}
						toRead := int64(len(buf))
						if remaining < toRead {
							toRead = remaining
						}
						nr, rErr := resp.Body.Read(buf[:toRead])
						if nr > 0 {
							if _, wErr := partFile.WriteAt(buf[:nr], writeOffset); wErr != nil {
								return fmt.Errorf("downloader: write chunk %d at offset %d: %w", chunkIdx, writeOffset, wErr)
							}
							delta := int64(nr)
							writeOffset += delta
							remaining -= delta
							unsavedBytes += delta
							sessionCounter.Add(delta)
							speed.Add(delta)

							shouldSave := unsavedBytes >= metaCheckpointBytes || remaining == 0
							metaMu.Lock()
							meta.Chunks[chunkIdx].Downloaded += delta
							if remaining == 0 {
								meta.Chunks[chunkIdx].Done = true
							}
							if shouldSave {
								_ = persistMetaLocked()
								unsavedBytes = 0
							}
							metaMu.Unlock()

							snapshotProgress(remaining == 0)
						}
						if rErr != nil {
							if errors.Is(rErr, io.EOF) {
								if remaining == 0 {
									return nil
								}
								return fmt.Errorf("downloader: chunk %d unexpected EOF with %d bytes remaining", chunkIdx, remaining)
							}
							return rErr
						}
					}
					return nil
				}()

				if readLoopErr != nil {
					recordErr(readLoopErr)
					return
				}
			}
		}()
	}

	wg.Wait()

	// Always persist final chunk offsets to .part.meta.json on exit (especially on ctx cancellation!)
	// before closing partFile so crash/interrupt resume is 100% deterministic.
	if fallbackFlag.Load() && ctx.Err() == nil {
		_ = partFile.Close()
		_ = os.Remove(metaPath)
		return false, 0, true, nil
	}

	metaMu.Lock()
	_ = persistMetaLocked()
	metaMu.Unlock()

	_ = partFile.Sync()
	closeErr := partFile.Close()

	if firstErr != nil {
		if ctx.Err() != nil {
			return resumed, sessionCounter.Load(), false, ctx.Err()
		}
		return resumed, sessionCounter.Load(), false, firstErr
	}
	if ctx.Err() != nil {
		return resumed, sessionCounter.Load(), false, ctx.Err()
	}
	if closeErr != nil {
		return resumed, sessionCounter.Load(), false, closeErr
	}

	snapshotProgress(true)
	return resumed, sessionCounter.Load(), false, nil
}

func (d *Downloader) downloadSingleStream(
	ctx context.Context,
	client *http.Client,
	resolved *types.ResolveResult,
	actualURL string,
	partPath string,
	metaPath string,
	routeLabel string,
	speed *speedTracker,
	progressFn func(types.DownloadProgress),
) (int64, error) {
	_ = os.Remove(metaPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, actualURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", userAgentHeader)

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("downloader: fetch %s: %w", types.RedactURL(actualURL), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		sample, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if cType, challenged := resolver.DetectBotChallenge(resp.StatusCode, resp.Header, sample); challenged {
			return 0, &resolver.BotChallengeError{
				Warning: types.BotChallengeWarning{
					Site:          actualURL,
					TriggerURL:    types.RedactURL(actualURL),
					StatusCode:    resp.StatusCode,
					ChallengeType: cType,
					Message:       "download target triggered human verification gate; automated bypass is prohibited",
				},
			}
		}
		return 0, fmt.Errorf("downloader: HTTP %d from %s", resp.StatusCode, types.RedactURL(actualURL))
	}

	totalBytes := resolved.FileSize
	if resp.ContentLength > 0 {
		totalBytes = resp.ContentLength
	}

	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("downloader: open staging file %q: %w", partPath, err)
	}

	buf := make([]byte, ioBufferSize)
	var written int64
	var lastEmit time.Time

	for {
		if err := ctx.Err(); err != nil {
			_ = partFile.Close()
			return written, err
		}
		nr, rErr := resp.Body.Read(buf)
		if nr > 0 {
			nw, wErr := partFile.Write(buf[:nr])
			written += int64(nw)
			speed.Add(int64(nw))
			if wErr != nil {
				_ = partFile.Close()
				return written, fmt.Errorf("downloader: write %q: %w", partPath, wErr)
			}
			if nw != nr {
				_ = partFile.Close()
				return written, io.ErrShortWrite
			}

			if progressFn != nil && time.Since(lastEmit) >= progressThrottleInterval {
				lastEmit = time.Now()
				mbps := speed.CurrentMBps()
				eta := 0.0
				if mbps > 0 && totalBytes > written {
					eta = float64(totalBytes-written) / (mbps * 1024.0 * 1024.0)
				}
				emitProgress(progressFn, types.DownloadProgress{
					Phase:           types.PhaseDownloading,
					FileName:        resolved.FileName,
					DownloadedBytes: written,
					TotalBytes:      totalBytes,
					SpeedMBps:       mbps,
					ETASeconds:      eta,
					RouteUsed:       routeLabel,
				})
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			_ = partFile.Close()
			return written, rErr
		}
	}

	if err := partFile.Sync(); err != nil {
		_ = partFile.Close()
		return written, err
	}
	if err := partFile.Close(); err != nil {
		return written, err
	}

	emitProgress(progressFn, types.DownloadProgress{
		Phase:           types.PhaseDownloading,
		FileName:        resolved.FileName,
		DownloadedBytes: written,
		TotalBytes:      written,
		SpeedMBps:       speed.CurrentMBps(),
		ETASeconds:      0,
		RouteUsed:       routeLabel,
	})
	return written, nil
}

func buildChunks(totalBytes, chunkSize int64, concurrency int) ([]types.ChunkState, int64) {
	effSize := chunkSize
	if effSize <= 0 {
		effSize = types.DefaultChunkSize
	}
	// When totalBytes fits within a single chunkSize (e.g. a 2 MiB~4 MiB payload with 4 MiB default ChunkSize)
	// and concurrency > 1, subdivide across concurrency segments so parallel Range workers are genuinely utilized.
	if concurrency > 1 && totalBytes <= effSize && totalBytes > 1 {
		targetSegments := int64(concurrency)
		if targetSegments > totalBytes {
			targetSegments = totalBytes
		}
		effSize = (totalBytes + targetSegments - 1) / targetSegments
	}

	var chunks []types.ChunkState
	var start int64
	idx := 0
	for start < totalBytes {
		end := start + effSize - 1
		if end >= totalBytes {
			end = totalBytes - 1
		}
		chunks = append(chunks, types.ChunkState{
			Index: idx,
			Start: start,
			End:   end,
		})
		start = end + 1
		idx++
	}
	return chunks, effSize
}

func tryLoadValidResumeMeta(partPath, metaPath string, expectedTotal int64, expectedETag string) (*types.PartMetadata, bool) {
	partInfo, err := os.Stat(partPath)
	if err != nil || partInfo.IsDir() || partInfo.Size() != expectedTotal {
		return nil, false
	}

	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, false
	}
	var meta types.PartMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, false
	}

	if meta.TotalBytes != expectedTotal || meta.TotalBytes <= 0 || len(meta.Chunks) == 0 {
		return nil, false
	}
	if meta.ETag != "" && expectedETag != "" && meta.ETag != expectedETag {
		return nil, false
	}

	// Verify chunk contiguity and bounds over [0, expectedTotal-1].
	var cursor int64
	for i, c := range meta.Chunks {
		if c.Index != i || c.Start != cursor || c.End < c.Start {
			return nil, false
		}
		span := c.End - c.Start + 1
		if c.Downloaded < 0 || c.Downloaded > span {
			return nil, false
		}
		cursor = c.End + 1
	}
	if cursor != expectedTotal {
		return nil, false
	}
	return &meta, true
}

func savePartMetaAtomic(metaPath string, meta *types.PartMetadata) error {
	payload, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("downloader: marshal part metadata: %w", err)
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(metaPath)
	tmpFile, err := os.CreateTemp(dir, ".part-meta-*.json.tmp")
	if err != nil {
		return fmt.Errorf("downloader: create temp part metadata: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	_ = tmpFile.Chmod(0o600)
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	var renameErr error
	for attempt := 0; attempt < 4; attempt++ {
		renameErr = os.Rename(tmpPath, metaPath)
		if renameErr == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if renameErr != nil {
		return renameErr
	}
	cleanup = false
	return nil
}

func resolveFinalOutputPath(outputPath, outputDir, fileName string) (string, error) {
	safeFile := filepath.Base(strings.ReplaceAll(strings.TrimSpace(fileName), `\`, `/`))
	if safeFile == "" || safeFile == "." || safeFile == ".." || safeFile == "/" || safeFile == string(filepath.Separator) {
		safeFile = "download.bin"
	}

	if out := strings.TrimSpace(outputPath); out != "" {
		if info, err := os.Stat(out); err == nil && info.IsDir() {
			return filepath.Join(out, safeFile), nil
		}
		return out, nil
	}
	if dir := strings.TrimSpace(outputDir); dir != "" {
		return filepath.Join(dir, safeFile), nil
	}
	return safeFile, nil
}

func routeDisplayLabel(route types.RouteConfig) string {
	if name := strings.TrimSpace(route.Name); name != "" {
		return name
	}
	if id := strings.TrimSpace(route.ID); id != "" {
		return id
	}
	if route.Kind != "" {
		return string(route.Kind)
	}
	return string(types.RouteDirect)
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func emitProgress(fn func(types.DownloadProgress), p types.DownloadProgress) {
	if fn != nil {
		fn(p)
	}
}

type speedSample struct {
	at    time.Time
	bytes int64
}

type speedTracker struct {
	mu      sync.Mutex
	start   time.Time
	total   int64
	samples []speedSample
}

func newSpeedTracker() *speedTracker {
	return &speedTracker{
		start:   time.Now(),
		samples: make([]speedSample, 0, 64),
	}
}

func (s *speedTracker) Add(n int64) {
	if n <= 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total += n
	s.samples = append(s.samples, speedSample{at: now, bytes: n})
	cutoff := now.Add(-speedWindowDuration)
	trimIdx := 0
	for trimIdx < len(s.samples) && s.samples[trimIdx].at.Before(cutoff) {
		trimIdx++
	}
	if trimIdx > 0 {
		s.samples = append(s.samples[:0], s.samples[trimIdx:]...)
	}
}

func (s *speedTracker) CurrentMBps() float64 {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.total <= 0 {
		return 0
	}

	cutoff := now.Add(-speedWindowDuration)
	var windowBytes int64
	var earliest time.Time
	for _, smp := range s.samples {
		if !smp.at.Before(cutoff) {
			if earliest.IsZero() {
				earliest = smp.at
			}
			windowBytes += smp.bytes
		}
	}

	if windowBytes > 0 && !earliest.IsZero() {
		span := now.Sub(earliest).Seconds()
		if span >= 0.05 {
			return (float64(windowBytes) / (1024.0 * 1024.0)) / span
		}
	}

	// Sub-50ms fast loopback fallback: compute from overall transfer start.
	elapsed := now.Sub(s.start).Seconds()
	if elapsed < 0.0001 {
		elapsed = 0.0001
	}
	return (float64(s.total) / (1024.0 * 1024.0)) / elapsed
}

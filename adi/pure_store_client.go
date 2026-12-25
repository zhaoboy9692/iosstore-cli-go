// Pure-Go, zero-CGO CoreADI Store adapter.
//
// PureADIStoreClient adapts a PureADIHeadersProvider into the adi.AmdProvider
// contract consumed by iosstore/store, using only the Go standard library,
// without any CGO or emulator dependency. The static X-Apple-AMD /
// X-Apple-AMD-M headers are served from a 515-byte CoreADI adi.pb loaded from
// disk. Provisioning entry points are exposed as optional StartFunc / EndFunc
// hooks so a pure-Go StartProvisioningPure / EndProvisioningPure implementation
// can be mounted later without modifying this adapter.
package adi

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// PureStartProvisioningFunc is the provisioning-start hook signature. It
// matches StartProvisioningRandomPure so the pure-Go implementation can be
// assigned directly (or wrapped to pin seeds/timestamp).
type PureStartProvisioningFunc func(spim []byte, deviceID [16]byte) (session uint32, cpim []byte, err error)

// PureEndProvisioningFunc is the provisioning-end hook signature, reserved for
// a future pure-Go EndProvisioningPure implementation.
type PureEndProvisioningFunc func(session uint32, ptm, tk []byte) error

// Compile-time check that PureADIStoreClient satisfies the Store ADI provider
// interface used by iosstore/store (store.AmdProvider aliases adi.AmdProvider).
var _ AmdProvider = (*PureADIStoreClient)(nil)

// PureADIStoreClient is a concurrency-safe pure-Go implementation of
// AmdProvider backed by a cached PureADIHeadersProvider.
//
// StartFunc and EndFunc may be injected before first use (or via SetHooks) to
// enable provisioning. Sessions started through StartFunc are tracked until
// EndProvisioning, DestroyProvisioning or EraseProvisioning.
type PureADIStoreClient struct {
	mu        sync.RWMutex
	adiPBPath string
	deviceID  [16]byte
	provider  *PureADIHeadersProvider
	StartFunc PureStartProvisioningFunc
	EndFunc   PureEndProvisioningFunc
	sessions  map[uint32]struct{}

	// provMu serializes provisioning lifecycle transitions. Callbacks run
	// without holding mu so hooks may safely call Headers/HeadersAt.
	provMu sync.Mutex
}

func loadPureADIHeadersProvider(path string, deviceID [16]byte) (*PureADIHeadersProvider, error) {
	adiPB, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pure provider: read %s: %w", path, err)
	}
	p, err := NewPureADIHeadersProviderWithDeviceID(adiPB, deviceID)
	if err == nil {
		return p, nil
	}
	if len(adiPB) == pb515ADIPBLen {
		if fallback, ferr := NewPureADIHeadersProvider(adiPB); ferr == nil {
			return fallback, nil
		}
	}
	return nil, err
}

// NewPureADIStoreClient loads any valid CoreADI adi.pb (492..516 bytes) from
// adiPBPath and returns a client bound to deviceID. The file is validated
// eagerly so invalid or missing dumps fail fast.
func NewPureADIStoreClient(adiPBPath string, deviceID [16]byte) (*PureADIStoreClient, error) {
	if adiPBPath == "" {
		return nil, fmt.Errorf("pure store client: adi.pb path is empty")
	}
	provider, err := loadPureADIHeadersProvider(adiPBPath, deviceID)
	if err != nil {
		return nil, fmt.Errorf("pure store client: %w", err)
	}
	return &PureADIStoreClient{
		adiPBPath: adiPBPath,
		deviceID:  deviceID,
		provider:  provider,
		sessions:  make(map[uint32]struct{}),
	}, nil
}

// NewPureADIStoreClientLazy initializes a PureADIStoreClient that loads
// adiPBPath (or its .n123 unpacked cache) if present on disk, or starts
// unprovisioned (nil provider) if neither exists yet so ProvisionStore can run
// Start/EndProvisioning.
func NewPureADIStoreClientLazy(adiPBPath string, deviceID [16]byte) (*PureADIStoreClient, error) {
	if adiPBPath == "" {
		return nil, fmt.Errorf("pure store client: adi.pb path is empty")
	}
	var provider *PureADIHeadersProvider
	if raw, err := os.ReadFile(adiPBPath + ".n123"); err == nil && len(raw) == pb515N1Len+pb515N2Len+pb515N3Len {
		var n1 [pb515N1Len]byte
		var n2 [pb515N2Len]byte
		var n3 [pb515N3Len]byte
		copy(n1[:], raw[0:pb515N1Len])
		copy(n2[:], raw[pb515N1Len:pb515N1Len+pb515N2Len])
		copy(n3[:], raw[pb515N1Len+pb515N2Len:])
		p, err := NewPureADIHeadersProviderFromN123(n1, n2, n3)
		if err != nil {
			return nil, fmt.Errorf("pure store client: %w", err)
		}
		provider = p
	} else if _, err := os.Stat(adiPBPath); err == nil {
		p, err := loadPureADIHeadersProvider(adiPBPath, deviceID)
		if err != nil {
			return nil, fmt.Errorf("pure store client: %w", err)
		}
		provider = p
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("pure store client: stat adi.pb: %w", err)
	}
	return &PureADIStoreClient{
		adiPBPath: adiPBPath,
		deviceID:  deviceID,
		provider:  provider,
		sessions:  make(map[uint32]struct{}),
	}, nil
}

// SetUnpackedN123 installs a PureADIHeadersProvider directly from plaintext
// (N1, N2, N3) secrets exported by EndProvisioningWithSessionAndSecretsPure.
func (c *PureADIStoreClient) SetUnpackedN123(n1 [pb515N1Len]byte, n2 [pb515N2Len]byte, n3 [pb515N3Len]byte) error {
	if c == nil {
		return fmt.Errorf("pure store client: nil receiver")
	}
	p, err := NewPureADIHeadersProviderFromN123(n1, n2, n3)
	if err != nil {
		return fmt.Errorf("pure store client: set n123: %w", err)
	}
	c.mu.Lock()
	c.provider = p
	c.mu.Unlock()
	return nil
}

// SetHooks atomically installs or clears the provisioning StartFunc / EndFunc
// callbacks. Passing nil clears the corresponding hook.
func (c *PureADIStoreClient) SetHooks(start PureStartProvisioningFunc, end PureEndProvisioningFunc) error {
	if c == nil {
		return fmt.Errorf("pure store client: nil receiver")
	}
	c.mu.Lock()
	c.StartFunc = start
	c.EndFunc = end
	c.mu.Unlock()
	return nil
}

// AdiPBPath returns the on-disk path of the bound adi.pb dump.
func (c *PureADIStoreClient) AdiPBPath() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	path := c.adiPBPath
	c.mu.RUnlock()
	return path
}

// DeviceID returns a copy of the 16-byte device identifier.
func (c *PureADIStoreClient) DeviceID() [16]byte {
	if c == nil {
		return [16]byte{}
	}
	c.mu.RLock()
	id := c.deviceID
	c.mu.RUnlock()
	return id
}

// providerSnapshot returns the cached provider, lazily loading it from disk if
// the cache is empty.
func (c *PureADIStoreClient) providerSnapshot() (*PureADIHeadersProvider, error) {
	if c == nil {
		return nil, fmt.Errorf("pure store client: nil receiver")
	}
	c.mu.RLock()
	p := c.provider
	path := c.adiPBPath
	deviceID := c.deviceID
	c.mu.RUnlock()
	if p != nil {
		return p, nil
	}
	if path == "" {
		return nil, fmt.Errorf("pure store client: adi.pb path is empty")
	}
	loaded, err := loadPureADIHeadersProvider(path, deviceID)
	if err != nil {
		return nil, fmt.Errorf("pure store client: %w", err)
	}
	c.mu.Lock()
	if c.provider == nil {
		c.provider = loaded
	}
	p = c.provider
	c.mu.Unlock()
	return p, nil
}

// ReloadFromDisk re-reads and validates adiPBPath, replacing the cached
// provider atomically. On error the previously cached provider is retained.
func (c *PureADIStoreClient) ReloadFromDisk() error {
	if c == nil {
		return fmt.Errorf("pure store client: nil receiver")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.adiPBPath == "" {
		return fmt.Errorf("pure store client: adi.pb path is empty")
	}
	p, err := loadPureADIHeadersProvider(c.adiPBPath, c.deviceID)
	if err != nil {
		return fmt.Errorf("pure store client: reload: %w", err)
	}
	c.provider = p
	return nil
}

// Headers implements AmdProvider.Headers using the current Unix time.
func (c *PureADIStoreClient) Headers() (*AmdHeaders, error) {
	p, err := c.providerSnapshot()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	amd, amdm, err := p.Headers()
	if err != nil {
		return nil, err
	}
	return &AmdHeaders{AMD: amd, AMDM: amdm}, nil
}

// HeadersAt computes the AMD / AMD-M header pair for the given Unix timestamp
// in seconds. It mirrors PureADIHeadersProvider.HeadersAt.
func (c *PureADIStoreClient) HeadersAt(tsec int64) (*AmdHeaders, error) {
	p, err := c.providerSnapshot()
	if err != nil {
		return nil, err
	}
	amd, amdm, err := p.HeadersAt(tsec)
	if err != nil {
		return nil, err
	}
	return &AmdHeaders{AMD: amd, AMDM: amdm}, nil
}

// StartProvisioning implements AmdProvider.StartProvisioning. The injected
// StartFunc returns (session, cpim); this method converts that back into the
// Store interface order (cpim, session).
func (c *PureADIStoreClient) StartProvisioning(spim []byte) ([]byte, uint32, error) {
	if c == nil {
		return nil, 0, fmt.Errorf("pure store client: nil receiver")
	}
	if len(spim) == 0 {
		return nil, 0, fmt.Errorf("pure store client: empty provisioning challenge")
	}
	c.provMu.Lock()
	defer c.provMu.Unlock()

	c.mu.RLock()
	start := c.StartFunc
	deviceID := c.deviceID
	c.mu.RUnlock()
	if start == nil {
		return nil, 0, fmt.Errorf("pure store client: StartProvisioning hook not configured")
	}

	session, cpim, err := start(append([]byte(nil), spim...), deviceID)
	if err != nil {
		return nil, 0, err
	}
	if session == 0 {
		return nil, 0, fmt.Errorf("pure store client: StartProvisioning hook returned session 0")
	}
	if len(cpim) == 0 {
		return nil, 0, fmt.Errorf("pure store client: StartProvisioning hook returned empty cpim")
	}

	c.mu.Lock()
	if c.sessions == nil {
		c.sessions = make(map[uint32]struct{})
	}
	c.sessions[session] = struct{}{}
	c.mu.Unlock()
	return append([]byte(nil), cpim...), session, nil
}

// EndProvisioning implements AmdProvider.EndProvisioning by forwarding to the
// injected EndFunc. The session stays active if the hook fails so the caller's
// deferred DestroyProvisioning can still clean it up.
func (c *PureADIStoreClient) EndProvisioning(session uint32, ptm, tk []byte) error {
	if c == nil {
		return fmt.Errorf("pure store client: nil receiver")
	}
	c.provMu.Lock()
	defer c.provMu.Unlock()

	c.mu.RLock()
	end := c.EndFunc
	_, active := c.sessions[session]
	c.mu.RUnlock()
	if end == nil {
		return fmt.Errorf("pure store client: EndProvisioning hook not configured")
	}
	if !active {
		return fmt.Errorf("pure store client: unknown provisioning session %d", session)
	}

	if err := end(session, append([]byte(nil), ptm...), append([]byte(nil), tk...)); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.sessions, session)
	c.mu.Unlock()
	return nil
}

// DestroyProvisioning implements AmdProvider.DestroyProvisioning by dropping
// the tracked session. It is idempotent only for failures: an unknown session
// returns a clear error.
func (c *PureADIStoreClient) DestroyProvisioning(session uint32) error {
	if c == nil {
		return fmt.Errorf("pure store client: nil receiver")
	}
	c.provMu.Lock()
	defer c.provMu.Unlock()

	c.mu.Lock()
	_, active := c.sessions[session]
	if active {
		delete(c.sessions, session)
	}
	c.mu.Unlock()
	if !active {
		return fmt.Errorf("pure store client: unknown provisioning session %d", session)
	}
	return nil
}

// Synchronize implements AmdProvider.Synchronize with the pure-Go CoreADI
// algorithm. It returns the 60-byte machine identifier (N1) and the 117-byte
// client Sync message for the 32-byte server Sync message. The provisioned
// record is not modified; a caller that receives "syncState: RP" from the
// Store sync endpoint should call EraseProvisioning.
func (c *PureADIStoreClient) Synchronize(sim []byte) (mid, srm []byte, err error) {
	if c == nil {
		return nil, nil, fmt.Errorf("pure store client: nil receiver")
	}
	p, err := c.providerSnapshot()
	if err != nil {
		return nil, nil, err
	}
	srm, err = ComputeAMDSyncCoreADIPure(p.n2[:], p.n3[:], sim, time.Now().Unix(), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("pure store client: %w", err)
	}
	return ComputeMID(p.n1[:], p.pre, p.tables), srm, nil
}

// EraseProvisioning implements AmdProvider.EraseProvisioning by clearing all
// tracked provisioning sessions, dropping the cached header provider, and
// removing the persisted adi.pb and .n123 cache files from disk (matching
// CoreADI semantics when Store sync returns syncState=RP).
func (c *PureADIStoreClient) EraseProvisioning() error {
	if c == nil {
		return fmt.Errorf("pure store client: nil receiver")
	}
	c.provMu.Lock()
	defer c.provMu.Unlock()

	c.mu.Lock()
	c.sessions = make(map[uint32]struct{})
	c.provider = nil
	path := c.adiPBPath
	c.mu.Unlock()

	if path != "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("pure store client: erase %s: %w", path, err)
		}
		if err := os.Remove(path + ".n123"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("pure store client: erase %s.n123: %w", path, err)
		}
	}
	return nil
}

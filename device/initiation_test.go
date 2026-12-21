/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/wireguard-go/conn"
	"github.com/netbirdio/wireguard-go/conn/bindtest"
	"github.com/netbirdio/wireguard-go/tun/tuntest"
)

// initiationCountingBind counts the handshake initiations a device puts on the wire and the
// sends the underlying bind rejected.
type initiationCountingBind struct {
	conn.Bind
	initiations atomic.Int32
	sendErrors  atomic.Int32
	// failNext makes the next send fail. entered and release, when set, hold a send
	// until the test lets it go.
	failNext atomic.Bool
	entered  chan struct{}
	release  chan struct{}
	// gsoRetried reports each send as delivered by a retry with GSO disabled.
	gsoRetried atomic.Bool
}

func (b *initiationCountingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.failNext.Swap(false) {
		return errors.New("send failed on purpose")
	}
	if b.release != nil {
		select {
		case b.entered <- struct{}{}:
		default:
		}
		<-b.release
	}
	err := b.Bind.Send(bufs, ep)
	if err != nil {
		b.sendErrors.Add(1)
		return err
	}
	for _, buf := range bufs {
		if len(buf) >= 4 && binary.LittleEndian.Uint32(buf) == MessageInitiationType {
			b.initiations.Add(1)
		}
	}
	if b.gsoRetried.Load() {
		return conn.ErrUDPGSODisabled{}
	}
	return nil
}

// idleEndpoint stands for the placeholder endpoint an idle peer points at until it is woken.
const idleEndpoint = "127.0.0.1:9"

// newInitiationTestDevice returns a running device with one peer that has no keepalive, the
// state of a peer that has not been woken yet.
func newInitiationTestDevice(t *testing.T, peerKey NoisePublicKey, peerLines ...string) (*Device, *initiationCountingBind) {
	t.Helper()

	binds := bindtest.NewChannelBinds()
	bind := &initiationCountingBind{Bind: binds[0]}
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), bind, NewLogger(LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	sk := randomPrivateKey(t)
	cfg := uapiCfg(
		"private_key", hex.EncodeToString(sk[:]),
		"listen_port", "0",
		"public_key", hex.EncodeToString(peerKey[:]),
		"allowed_ip", "1.0.0.2/32",
	)
	for _, line := range peerLines {
		cfg += line + "\n"
	}
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("bring up device: %v", err)
	}
	return dev, bind
}

// expectInitiations fails the test unless exactly want initiations were sent. It checks again
// after a short wait so a late second initiation is not missed.
func expectInitiations(t *testing.T, bind *initiationCountingBind, want int32, what string) {
	t.Helper()

	if got := bind.initiations.Load(); got != want {
		t.Fatalf("%s: %d handshake initiations, want %d", what, got, want)
	}
	time.Sleep(50 * time.Millisecond)
	if got := bind.initiations.Load(); got != want {
		t.Fatalf("%s: %d handshake initiations after settling, want %d", what, got, want)
	}
	if got := bind.sendErrors.Load(); got != 0 {
		t.Fatalf("%s: %d sends were rejected by the bind", what, got)
	}
}

// waitBlockedOnLock returns once a goroutine running function is waiting for a mutex, and
// fails the test if done is closed first.
func waitBlockedOnLock(t *testing.T, done <-chan struct{}, function string) {
	t.Helper()

	stacks := make([]byte, 1<<20)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("%s finished instead of waiting", function)
		default:
		}
		for _, stack := range strings.Split(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			if strings.Contains(stack, function) && strings.Contains(stack, "[sync.Mutex.Lock") {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s never waited for a lock", function)
}

// A woken peer is given its endpoint and the persistent keepalive in one update. A second
// initiation replaces the first one's handshake state, so the response to the first is dropped
// as stale while the remote rejects the second as a replay if it falls into the same timestamp
// step: both sides then wait for the retry timer. One update must send one initiation.
func TestEndpointAndKeepaliveInOneUpdateSendOneInitiation(t *testing.T) {
	peerKey := randomPublicKey(t)

	t.Run("uapi", func(t *testing.T) {
		dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)

		err := dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:1\npersistent_keepalive_interval=25\n", hex.EncodeToString(peerKey[:])))
		if err != nil {
			t.Fatalf("wake peer: %v", err)
		}
		expectInitiations(t, bind, 1, "endpoint and keepalive in one update")
	})

	t.Run("typed after clearing the endpoint", func(t *testing.T) {
		dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
		dev.LookupPeer(peerKey).ClearEndpoint()

		keepalive := 25 * time.Second
		err := dev.ConfigurePeer(peerKey, PeerConfig{
			Endpoint:            testEndpoint(t, dev, "127.0.0.1:1"),
			PersistentKeepalive: &keepalive,
			AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("1.0.0.2/32")},
		})
		if err != nil {
			t.Fatalf("wake peer: %v", err)
		}
		expectInitiations(t, bind, 1, "endpoint and keepalive in one typed update")
	})
}

func TestEndpointChangeAloneSendsOneInitiation(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)

	if err := dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:1\n", hex.EncodeToString(peerKey[:]))); err != nil {
		t.Fatalf("set endpoint: %v", err)
	}
	expectInitiations(t, bind, 1, "endpoint change without keepalive")
}

func TestKeepaliveAloneSendsOneInitiation(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint=127.0.0.1:1")
	expectInitiations(t, bind, 0, "peer with an endpoint and nothing to send")

	if err := dev.IpcSet(fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=25\n", hex.EncodeToString(peerKey[:]))); err != nil {
		t.Fatalf("enable keepalive: %v", err)
	}
	expectInitiations(t, bind, 1, "keepalive without an endpoint change")
}

func TestPeerSectionFlagsDoNotCarryOver(t *testing.T) {
	first := randomPublicKey(t)
	second := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, first, "endpoint="+idleEndpoint)

	add := fmt.Sprintf("public_key=%s\nallowed_ip=1.0.0.3/32\nendpoint=127.0.0.1:1\n", hex.EncodeToString(second[:]))
	if err := dev.IpcSet(add); err != nil {
		t.Fatalf("add second peer: %v", err)
	}

	// Only the first peer changes its endpoint, the second is merely named.
	update := fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:1\npublic_key=%s\n", hex.EncodeToString(first[:]), hex.EncodeToString(second[:]))
	if err := dev.IpcSet(update); err != nil {
		t.Fatalf("update peers: %v", err)
	}
	expectInitiations(t, bind, 1, "one of two peers changed its endpoint")
}

func TestEndpointAfterClearOverUAPISendsOneInitiation(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	dev.LookupPeer(peerKey).ClearEndpoint()

	if err := dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:1\n", hex.EncodeToString(peerKey[:]))); err != nil {
		t.Fatalf("set endpoint: %v", err)
	}
	expectInitiations(t, bind, 1, "endpoint set after clearing it")
}

// An outbound packet can start a handshake after the new endpoint is stored but before the
// update's own initiation runs. The steps are driven by hand to hit that window.
func TestDataPathInitiationDuringEndpointChangeIsNotRepeated(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	peer := dev.LookupPeer(peerKey)

	state := ipcSetPeer{Peer: peer}
	state.endpointChanged = peer.setEndpoint(testEndpoint(t, dev, "127.0.0.1:1"))
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatalf("data path initiation: %v", err)
	}
	state.handlePostConfig()

	expectInitiations(t, bind, 1, "initiation from the data path during an endpoint change")
}

func TestFailedDataPathInitiationDoesNotSuppressEndpointChange(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	peer := dev.LookupPeer(peerKey)

	state := ipcSetPeer{Peer: peer}
	state.endpointChanged = peer.setEndpoint(testEndpoint(t, dev, "127.0.0.1:1"))
	bind.failNext.Store(true)
	if err := peer.SendHandshakeInitiation(false); err == nil {
		t.Fatal("data path initiation: send did not fail")
	}
	state.handlePostConfig()

	expectInitiations(t, bind, 1, "initiation after a failed send")
}

// The data path is held inside its send while the update runs, so the update has to wait
// for it and see where it went.
func TestEndpointChangeWaitsForDataPathInitiation(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	peer := dev.LookupPeer(peerKey)

	state := ipcSetPeer{Peer: peer}
	state.endpointChanged = peer.setEndpoint(testEndpoint(t, dev, "127.0.0.1:1"))
	bind.entered = make(chan struct{}, 1)
	bind.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(bind.release) })
	// Registered after the device cleanup, so it runs first and Close is not left waiting.
	t.Cleanup(release)

	sent := make(chan error, 1)
	go func() { sent <- peer.SendHandshakeInitiation(false) }()
	<-bind.entered

	configured := make(chan struct{})
	go func() {
		state.handlePostConfig()
		close(configured)
	}()
	waitBlockedOnLock(t, configured, "initiateOnEndpointChange")
	release()

	if err := <-sent; err != nil {
		t.Fatalf("data path initiation: %v", err)
	}
	select {
	case <-configured:
	case <-time.After(5 * time.Second):
		t.Fatal("update did not finish after the send was released")
	}
	expectInitiations(t, bind, 1, "update during a data path initiation")
}

func TestInitiationDeliveredByGSORetryCounts(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	peer := dev.LookupPeer(peerKey)

	state := ipcSetPeer{Peer: peer}
	state.endpointChanged = peer.setEndpoint(testEndpoint(t, dev, "127.0.0.1:1"))
	bind.gsoRetried.Store(true)
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatalf("data path initiation: %v", err)
	}
	state.handlePostConfig()

	expectInitiations(t, bind, 1, "initiation delivered by a retry")
}

// Replacing the private key drops the pending handshake, so its initiation no longer counts.
func TestClearedHandshakeInitiatesAgainOnEndpointChange(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	peer := dev.LookupPeer(peerKey)

	state := ipcSetPeer{Peer: peer}
	state.endpointChanged = peer.setEndpoint(testEndpoint(t, dev, "127.0.0.1:1"))
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatalf("data path initiation: %v", err)
	}
	peer.ExpireCurrentKeypairs()
	state.handlePostConfig()

	expectInitiations(t, bind, 2, "initiation after the pending handshake was cleared")
}

// A later initiation that never left must not inherit the delivery of the one before it.
func TestFailedRetransmissionDoesNotSuppressEndpointChange(t *testing.T) {
	peerKey := randomPublicKey(t)
	dev, bind := newInitiationTestDevice(t, peerKey, "endpoint="+idleEndpoint)
	peer := dev.LookupPeer(peerKey)

	state := ipcSetPeer{Peer: peer}
	state.endpointChanged = peer.setEndpoint(testEndpoint(t, dev, "127.0.0.1:1"))
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatalf("data path initiation: %v", err)
	}

	// Age the send past the throttle, as if the retry timer had come due.
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Time{}
	peer.handshake.mutex.Unlock()
	bind.failNext.Store(true)
	if err := peer.SendHandshakeInitiation(true); err == nil {
		t.Fatal("retransmission: send did not fail")
	}
	state.handlePostConfig()

	expectInitiations(t, bind, 2, "initiation after a failed retransmission")
}

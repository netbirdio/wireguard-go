/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Konstantinos Spartalis <scoon405@gmail.com>. All Rights Reserved.
 */

package tun

import (
	"net"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Compile-time check that ifgroupreq matches the struct size encoded in SIOCGIFGROUP.
var _ [(unix.SIOCGIFGROUP >> 16) & 0x1fff]byte = [unsafe.Sizeof(ifgroupreq{})]byte{}

func TestValidatePersistentName(t *testing.T) {
	for _, name := range []string{"wt0", "nb-0", "tun_1", "igb0.10", "abcdefghijklmno"} {
		if err := validatePersistentName(name); err != nil {
			t.Errorf("validatePersistentName(%q) unexpected error: %v", name, err)
		}
	}
	for _, name := range []string{"", "abcdefghijklmnop", "-wt0", ".wt0", ".", "..", "a/b", "../wt0", "wt 0"} {
		if err := validatePersistentName(name); err == nil {
			t.Errorf("validatePersistentName(%q) expected error, got nil", name)
		}
	}
}

func TestNativeTunClosePersistentSkipsDestroy(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer w.Close()

	// Use a nonexistent interface name: if Close called tunDestroy it would
	// return an error (ENXIO/EPERM), whereas persist=true must skip it.
	nt := &NativeTun{
		name:        "nb-nonexistent0",
		tunFile:     r,
		events:      make(chan Event, 1),
		errors:      make(chan error, 1),
		routeSocket: -1,
		persist:     true,
	}

	if err := nt.Close(); err != nil {
		t.Fatalf("Close() with persist=true returned error: %v", err)
	}
	if _, open := <-nt.Events(); open {
		t.Fatalf("events channel still open after Close()")
	}
	if err := nt.Close(); err != nil {
		t.Fatalf("second Close() returned error: %v", err)
	}
}

func TestIfgroupreqSize(t *testing.T) {
	const want = (unix.SIOCGIFGROUP >> 16) & 0x1fff
	if got := unsafe.Sizeof(ifgroupreq{}); got != want {
		t.Fatalf("unsafe.Sizeof(ifgroupreq{}) = %d, want %d", got, want)
	}
}

func TestTunHasGroup(t *testing.T) {
	if _, err := net.InterfaceByName("lo0"); err != nil {
		t.Skip("lo0 interface not available")
	}

	hasLo, err := tunHasGroup("lo0", "lo")
	if err != nil {
		t.Fatalf("tunHasGroup(lo0, lo) error: %v", err)
	}
	if !hasLo {
		t.Fatalf("expected lo0 to belong to group lo")
	}

	hasTun, err := tunHasGroup("lo0", "tun")
	if err != nil {
		t.Fatalf("tunHasGroup(lo0, tun) error: %v", err)
	}
	if hasTun {
		t.Fatalf("expected lo0 not to belong to group tun")
	}

	if _, err := tunHasGroup("nb-nonexistent0", "tun"); err == nil {
		t.Fatalf("expected error for nonexistent interface")
	}
}

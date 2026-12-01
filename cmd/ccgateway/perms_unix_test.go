//go:build unix

package main

import "testing"

func TestKubernetesSecretMountsAreNotFlaggedForGroupRead(t *testing.T) {
	const kubeletMode = 0o440 // what the kubelet gives a Secret volume when fsGroup is set
	if kubeletMode&looseBits(true) != 0 {
		t.Fatal("a group-readable Secret mount must not warn inside Kubernetes")
	}
	if kubeletMode&looseBits(false) == 0 {
		t.Fatal("outside Kubernetes group-readable must still warn")
	}
	if 0o644&looseBits(true) == 0 {
		t.Fatal("world-readable must warn everywhere")
	}
}

// wireguard-go opens ermine's hybrid response. To run: copy into device/ of
// github.com/tailscale/wireguard-go at a8c4fbf26d6c, build the ermine-wg tests
// (cargo test -p ermine-wg --no-run), then
//   ERMINE_WG_TEST=<test binary> go test ./device -run ErmineResponse -count=1 -v
package device

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

func ermineDevice(t *testing.T) *Device {
	sk, err := newPrivateKey()
	assertNil(t, err)
	d := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	t.Cleanup(d.Close)
	assertNil(t, d.SetPrivateKey(sk))
	return d
}

func TestErmineResponse(t *testing.T) {
	bin := os.Getenv("ERMINE_WG_TEST")
	if bin == "" {
		t.Skip("no ERMINE_WG_TEST")
	}
	for _, retry := range []bool{false, true} {
		dev := ermineDevice(t)
		ermine, err := newPrivateKey()
		assertNil(t, err)
		peer, err := dev.NewPeer(ermine.publicKey())
		assertNil(t, err)
		peer.SetHybridHandshake(true)
		peer.Start()

		msg1, err := dev.CreateMessageInitiation(peer)
		assertNil(t, err)
		msg1.IsRetry = retry
		p1 := make([]byte, MessageHybridInitiationSize)
		assertNil(t, msg1.marshal(p1))
		peer.cookieGenerator.AddMacs(p1)

		h := hex.EncodeToString
		in, err := json.Marshal(map[string]string{
			"responder_private": h(ermine[:]),
			"initiator_public":  h(dev.staticIdentity.publicKey[:]),
			"initiation":        h(p1),
		})
		assertNil(t, err)
		file := filepath.Join(t.TempDir(), "kat")
		assertNil(t, os.WriteFile(file, in, 0o600))
		cmd := exec.Command(bin, "--ignored", "--exact", "handshake::kat::answers_for_wireguard_go")
		cmd.Env = append(os.Environ(), "ERMINE_KAT_FILE="+file)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		data, err := os.ReadFile(file + ".out")
		assertNil(t, err)
		var got map[string]string
		assertNil(t, json.Unmarshal(data, &got))
		p2, err := hex.DecodeString(got["response"])
		assertNil(t, err)
		if len(p2) != MessageHybridResponseSize || PacketIsRetry(p2) != retry {
			t.Fatalf("response of %d bytes, retry %v", len(p2), PacketIsRetry(p2))
		}

		open := func(b []byte) *Peer {
			var msg2 MessageResponse
			assertNil(t, msg2.unmarshal(b))
			p, _ := dev.ConsumeMessageResponse(&msg2)
			return p
		}
		for _, at := range []int{20, 50, 1150, 1163} {
			bad := append([]byte(nil), p2...)
			bad[at] ^= 1
			if open(bad) != nil {
				t.Fatalf("opened with byte %d changed", at)
			}
		}
		if open(p2) != peer {
			t.Fatal("wireguard-go did not open the response")
		}
		var send, receive [32]byte
		KDF2(&send, &receive, peer.handshake.chainKey[:], nil)
		if h(send[:]) != got["receive"] || h(receive[:]) != got["send"] {
			t.Fatal("transport keys differ")
		}
	}
}

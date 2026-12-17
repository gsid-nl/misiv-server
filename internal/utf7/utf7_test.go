// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package utf7

import "testing"

func TestUTF7(t *testing.T) {
	for name, want := range map[string]string{
		"INBOX": "INBOX", "Ça va": "&AMc-a va", "R&D": "R&-D", "日本語": "&ZeVnLIqe-", "a/é/b": "a/&AOk-/b", "😀": "&2D3eAA-", "&é&": "&-&AOk-&-",
	} {
		if got := Encode(name); got != want {
			t.Errorf("%q is %q, not %q", name, got, want)
		}
		if got, ok := Decode(want); !ok || got != name {
			t.Errorf("%q is %q, not %q", want, got, name)
		}
	}
	for _, wrong := range []string{"&", "&AOk", "&A-", "&AOkA-", "&2D0-", "&A?A-"} {
		if got, ok := Decode(wrong); ok {
			t.Errorf("%q is %q", wrong, got)
		}
	}
}

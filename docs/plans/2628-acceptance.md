# Acceptance: device-policy-source (#2628)

The client is go-xkey's, and its tests are named in
[its plan 45](https://github.com/automate-the-things/go-xkey/blob/main/docs/plans/45.md).
The plan of this repository's part is [2628.md](2628.md).

Row text: xkey reads its device-share policy from the go-xkms backend in
remote mode and from its local store in embedded mode. The host applies
the stricter of its SO-sealed local policy (the `policy:` section) and the
go-xkms policy, which it caches signed for offline use.

## Items

| # | Item | Status | Where |
|---|---|---|---|
| 1 | The host applies the stricter of the SO-sealed local policy and the go-xkms policy | open | go-xkey plan 45: the merge `DeviceSharePolicy.Stricter` stands; slices 3, 5, 8 and 9 route pairing and phone sync through it |
| 2 | The host caches the go-xkms policy signed for offline use | open | go-xkey plan 45, slice 7 |
| 3 | xkey reads the policy from the go-xkms backend in remote mode | open | go-xkms row `device-policy-document` (#3214) serves it; go-xkey plan 45, slice 6, reads it |
| 4 | xkey reads the policy from its local store in embedded mode | open | the embedded service of #3214; go-xkey plan 45 |

The policy document, its store and its signing key are go-xkms's, in row
`device-policy-document`: the key is made in the tenant's key backend on the
first write and is never exported.

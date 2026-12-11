# Legacy store fixtures

Each fixture is a store written by go-xkms's own embedded constructors at a
past commit on main, so `upgrade_legacy_test.go` can open it with the current
code. Both hold the same three keys, put in sorted order through the returned
`Backend`'s `Put`, then closed with `Close`:

| key                     | value        |
|-------------------------|--------------|
| `keys/default/legacy-a` | `material-a` |
| `keys/default/legacy-b` | `material-b` |
| `keyversion/legacy-a`   | `v1`         |

| directory                | go-xkms commit (main)                      | go-qrdb pin   | constructors                                                     |
|--------------------------|--------------------------------------------|---------------|------------------------------------------------------------------|
| `legacy-v0.51.0/file`    | `ad36df58fb0ea6f9eb55ef5301fd7f1719ef724f` | v0.51.0-alpha | `NewFile` (`pkg/storage/qrdb`)                                   |
| `legacy-v0.51.0/pebble`  | `ad36df58fb0ea6f9eb55ef5301fd7f1719ef724f` | v0.51.0-alpha | `NewPebble` (`pkg/storage/qrdb`)                                 |
| `legacy-v0.58.5/file`    | `7a57138ae85d`                             | v0.58.5-alpha | `NewFile` (`pkg/storage/qrdb`)                                   |
| `legacy-v0.58.5/pebble`  | `7a57138ae85d`                             | v0.58.5-alpha | `NewPebble` (`pkg/storage/qrdb`)                                 |

`ad36df58fb` is the last commit on main whose `go.mod` pins go-qrdb
v0.51.0-alpha. No generator lives in this repository: a fixture is rewritten
by checking the commit out in a detached worktree outside the repository and
running a throwaway test in its `pkg/storage/qrdb` that calls the constructor,
puts the keys above and closes the backend.

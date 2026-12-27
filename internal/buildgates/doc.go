// Package buildgates holds the tests that keep the build and release
// configuration true to its own rules. It has no non-test code. By area:
//
//   - workflows: the CI jobs, their tiers, shards, runners, caches and
//     teardown, and the CI Gate that accepts or rejects their results;
//   - Makefile: the test, lint, vet and integration targets, their build tags
//     and the packages and images they select;
//   - Dockerfiles and compose files: the binaries, base images, health checks
//     and image tags, and the devcontainer and toolchain images;
//   - dependencies: the in-house module rules, the go-qrdb SDK boundary, and
//     the pins and mirrors of tools and packages;
//   - docs: the paths and references the documents name;
//   - release: the version stamped into the binaries and the published assets.
package buildgates

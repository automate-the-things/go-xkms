- **The container guides wait for the node and report a failed unseal.** The
  unseal commands wait, for a bounded time, until the sealed node answers, and
  end with an error when a copy fails or the answer is not 204. The readiness
  commands ask for a route of the XKMS API, which answers later than `/health`
  after an unseal, and the one in the troubleshooting part of
  `docs/deployment/docker.md` names the CA bundle of the Quick Start. (#4162)

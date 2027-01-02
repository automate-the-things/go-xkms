- **The production compose file and images publish the HTTP/3 port and report
  healthy with client certificates required.** HTTP/3 is on 8443/udp; the
  services published 8444/udp, which nothing opens. The health checks of the
  REST images open the port instead of sending a request without the client
  certificate the listener demands. A sealed container is now `healthy`: the
  check proves the port open, not the barrier. `examples/config/README.md` has
  the command that proves readiness, a complete unseal for each way to run the
  daemon, and a warning that the metrics port is plain HTTP. (#4162)

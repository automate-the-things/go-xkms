- **The OTA image-key calls carry the fields of a key pair on every
  transport.** Create, rotate and export accept `post_quantum_backend`,
  `hss_levels`, `lms_type` and `lmots_type`, sign accepts `post_quantum_data`,
  and the responses have a place for the HSS/LMS public key and signature. The
  service makes no pair yet: a request that sets one of these fields is refused
  with `ErrOTAImageAlgorithm`, and no key is made, rotated or used. The public
  key export now names its `algorithm`. For Go callers, `SignOTAImage` returns
  `*transport.OTAImageSignResponse` in place of `*transport.SignResponse`; the
  message on the wire keeps the earlier field numbers. An export over REST,
  QUIC or the `xkms.exportOTAImagePublicKey` method now sends `algorithm` to
  the service, so a name other than `ES256` is refused there as it is on gRPC
  (#2623).

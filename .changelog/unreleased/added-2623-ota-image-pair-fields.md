- **The OTA image-key calls carry the fields of a key pair on every
  transport.** Create, rotate and export accept `post_quantum_backend`,
  `hss_levels`, `lms_type` and `lmots_type`, sign accepts `post_quantum_data`,
  and the responses have a place for the HSS/LMS public key
  (`post_quantum_raw`, `post_quantum_cose_key`) and signature
  (`post_quantum_signature`). The service makes no pair yet: a request that has
  one of these fields, also with its zero value, is refused with
  `ErrOTAImageAlgorithm`, and no key is made, rotated or used. The clients
  refuse a classical answer to a request for a pair, and an export over REST or
  QUIC whose query string cannot be decoded is a 400. The public
  key export now names its `algorithm`. For Go callers, `SignOTAImage` returns
  `*transport.OTAImageSignResponse` in place of `*transport.SignResponse`; the
  message on the wire keeps the earlier field numbers. An export over REST,
  QUIC or the `xkms.exportOTAImagePublicKey` method now sends `algorithm` to
  the service, so a name other than `ES256` is refused there as it is on gRPC
  (#2623).

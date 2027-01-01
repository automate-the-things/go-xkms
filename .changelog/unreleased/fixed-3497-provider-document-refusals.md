- **A provider document hides no forged quote, and no client drops it.** An
  empty or oversized provider document made the appraisal of a quote with an
  invalid signature answer `absent`. The signature and the register values are
  now checked first, so such a quote is `forged`. The clients that send the
  protobuf request (gRPC, Unix socket and MCP) dropped the document. They now
  refuse a request that has one, with `pbconv.ErrProviderDocumentNotCarried`,
  before anything is sent. Refs #3497.

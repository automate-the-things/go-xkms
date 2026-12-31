- **Credential reads of a cloud seal (#3495)**. A cloud seal with
  `credential_source: preseal` keeps reading from the `datastore.path` the
  server started with when a reload names another one, reads while the barrier
  is sealed, and can still read while the server shuts down. The TPM seal path
  no longer leaves a copy of the wrapping key in memory.

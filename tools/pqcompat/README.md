# pqcompat

Checks that draft-15 control-plane code (the base commit, unmodified) handles
PCBs with additional signatures and TRCs with the new fields. Golden files are
passed between this checkout and an export of the base commit.

    tools/pqcompat/run.sh [OUT_DIR]

- `private/trust/pqcompat_test.go` (build tag `pqcompat`) is the new side:
  it generates the PKI (TRC N, TRC N+1 with an ML-DSA policy) and segments,
  later extends the segment returned by the old side and verifies it, runs
  the new-verifier NotifyTRC cases and measures PCB sizes.
- `old/compat_test.go` is the old side. It is copied into the old checkout
  and built with that checkout's Go version. It runs the segment through
  BeaconFromPB, segment verification, extension with the old signer,
  PathSegmentToPB, the sqlite beacon and path DBs, gRPC (bufconn) and connect
  (httptest) servers, and the registration and lookup handlers, and runs the
  old-verifier NotifyTRC cases.

Results are written as JSON to OUT_DIR.

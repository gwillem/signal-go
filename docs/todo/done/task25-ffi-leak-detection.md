# Task 25 · FFI leak detection

Completed on 2026-12-26. Run the ownership check with

```sh
make test TEST_FLAGS='-tags ffitrack -count=1'
```

Owned wrappers returned by constructors and accessors go through trackOwned.
Call releaseOwned after freeing a native pointer or transferring ownership
to Rust in a store callback. Borrowed callback inputs never enter the
registry. New test packages that use the FFI should include a tagged TestMain
like internal/store/ownership_test.go.

The registry uses weak Go pointer identities. An unreachable wrapper still
has an entry, and reuse of its memory cannot erase that entry. After tests and
cleanups finish, FFIReportLeaks prints allocation sites to the supplied logger
and returns a count. Tests fail for outstanding entries, independently of GC
timing. Normal builds use inline stubs. The check covers instrumented wrappers
only. Review temporary C buffers and native async handles separately.

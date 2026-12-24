# FFI Safety Rules

- All `*const c_char` parameters must be valid null-terminated UTF-8.
- `pk_init()` must be called exactly once before any prove/verify.
- `pk_configure_memory()` must be called before `pk_init()` if using custom allocator.
- All returned `PKBuf` must be freed exactly once via `pk_free_buf()`.
- All FFI functions wrap Rust code with `catch_panic()` to prevent unwinding across the FFI boundary.
- Dual allocator modes: callback-based (host delegates alloc/dealloc) or mmap-based (swap-to-disk).

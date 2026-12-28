;; Real WebAssembly module used by the workbench: FNV-1a checksum over linear memory.
;; Build with WABT wat2wasm (see artifacts/source/build-wasm.mjs).
(module
  (import "env" "log" (func $log (param i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "vaultcheck-license-v1")
  (func (export "add") (param i32 i32) (result i32)
    local.get 0
    local.get 1
    i32.add)
  (func (export "fnv1a") (param $ptr i32) (param $len i32) (result i32)
    (local $h i32) (local $i i32)
    (local.set $h (i32.const -2128831035))
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $h
          (i32.xor (local.get $h) (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))))
        (local.set $h (i32.mul (local.get $h) (i32.const 16777619)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)))
    (local.get $h))
)

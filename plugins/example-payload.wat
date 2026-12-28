(module
  (memory (export "memory") 2)

  (data (i32.const 1024) "{\"name\":\"echo-payload\",\"kind\":\"payload\",\"description\":\"returns pong\"}")

  (data (i32.const 2048) "\02\00\00\00{}pong")

  (func (export "mimify_abi_version") (result i32)
    i32.const 1)

  (func (export "mimify_manifest") (result i64)
    i64.const 4398046511173)

  (func (export "mimify_alloc") (param i32) (result i32)
    i32.const 4096)

  (func (export "mimify_invoke") (param i32 i32 i32) (result i64)
    i64.const 8796093022218)
)
